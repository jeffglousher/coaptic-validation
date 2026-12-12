"""Finite unprotected libcoap benchmark using the existing ESPHome/IDF shell."""
import ipaddress
from pathlib import Path
import re

import esphome.codegen as cg
import esphome.final_validate as fv
from esphome.components import esp32
from esphome.components.esp32.const import VARIANT_ESP32, VARIANT_ESP32S3
import esphome.config_validation as cv
from esphome.const import CONF_ID
from esphome.core import CORE

DEPENDENCIES = ["esp32", "logger"]
CONFLICTS_WITH = ["coaptic_probe", "coaptic_network"]
namespace = cg.esphome_ns.namespace("libcoap_benchmark")
LibcoapBenchmark = namespace.class_("LibcoapBenchmark", cg.Component)


def identity(value):
    value = cv.string(value)
    if not re.fullmatch(r"[0-9a-f]{32}", value):
        raise cv.Invalid("identity must be exactly 32 lowercase hexadecimal characters")
    return value


def private_peer(value):
    try:
        address = ipaddress.IPv4Address(cv.string(value))
    except ipaddress.AddressValueError as error:
        raise cv.Invalid("peer_address must be an IPv4 address") from error
    if not any(address in ipaddress.IPv4Network(network)
               for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise cv.Invalid("peer_address requires an explicit private IPv4 host")
    return str(address)


def native_toolchain(config):
    if not CORE.using_toolchain_esp_idf:
        raise cv.Invalid("libcoap benchmark requires the native esp-idf toolchain")
    if esp32.idf_version() != cv.Version(5, 5, 5):
        raise cv.Invalid("this benchmark fixture is pinned to ESP-IDF 5.5.5")
    return config


def validate_role(config):
    if config["role"] == "client" and "server_run_id" not in config:
        raise cv.Invalid("client role requires server_run_id")
    return config


CONFIG_SCHEMA = cv.All(
    cv.Schema({
        cv.GenerateID(): cv.declare_id(LibcoapBenchmark),
        cv.Required("qualification_only"): cv.All(cv.boolean, cv.one_of(True)),
        cv.Required("allow_unprotected"): cv.All(cv.boolean, cv.one_of(True)),
        cv.Optional("role", default="client"): cv.one_of("client", "server", lower=True),
        cv.Optional("ethernet_proxy_client", default=False): cv.boolean,
        cv.Optional("ethernet_proxy_server", default=False): cv.boolean,
        cv.Required("run_id"): identity,
        cv.Optional("server_run_id"): identity,
        cv.Required("peer_address"): private_peer,
        cv.Optional("peer_port", default=5683): cv.int_range(min=1, max=65535),
        cv.Optional("listen_port", default=5683): cv.int_range(min=1, max=65535),
        cv.Optional("start_delay_ms", default=30000): cv.int_range(min=0, max=120000),
    }).extend(cv.COMPONENT_SCHEMA),
    cv.only_on_esp32,
    cv.only_with_framework("esp-idf"),
    esp32.only_on_variant(supported=[VARIANT_ESP32, VARIANT_ESP32S3]),
    native_toolchain,
    validate_role,
)


def network_profile(config):
    full = fv.full_config.get()
    if config["ethernet_proxy_client"] or config["ethernet_proxy_server"]:
        if config["ethernet_proxy_client"] and config["ethernet_proxy_server"]:
            raise cv.Invalid("select only one Ethernet role")
        role = "server" if config["ethernet_proxy_server"] else "client"
        if (esp32.get_esp32_variant() != VARIANT_ESP32 or config["role"] != role
                or "ethernet" not in full or "wifi" in full or "bluetooth_proxy" not in full):
            raise cv.Invalid("Ethernet role requires matching classic ESP32 Ethernet Bluetooth proxy")
        proxy = full["bluetooth_proxy"]
        if not proxy["active"] or proxy["connection_slots"] != 4:
            raise cv.Invalid("the selected proxy profile requires four active connection slots")
        ota = full.get("ota", [])
        if (not full.get("api", {}).get("encryption", {}).get("key") or not ota
                or not all(entry["platform"] == "esphome"
                           and (entry.get("password") or "encryption" in entry) for entry in ota)):
            raise cv.Invalid("preserve encrypted native API and authenticated ESPHome OTA")
    elif esp32.get_esp32_variant() != VARIANT_ESP32S3 or "wifi" not in full:
        raise cv.Invalid("ordinary benchmark requires ESP32-S3 with Wi-Fi")
    return config


FINAL_VALIDATE_SCHEMA = network_profile


async def to_code(config):
    component = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(component, config)
    if config["ethernet_proxy_server"]:
        cg.add_define("LIBCOAP_BENCH_PROXY_SERVER")
        cg.add(component.require_start())
    cg.add(component.set_run_id(config["run_id"]))
    if "server_run_id" in config:
        cg.add(component.set_server_run_id(config["server_run_id"]))
    cg.add(component.set_server(config["role"] == "server"))
    cg.add(component.set_peer_address(int(ipaddress.IPv4Address(config["peer_address"]))))
    cg.add(component.set_peer_port(config["peer_port"]))
    cg.add(component.set_listen_port(config["listen_port"]))
    cg.add(component.set_start_delay_ms(config["start_delay_ms"]))
    # Public REQUIRES on the local manifest component exposes libcoap's headers
    # to ESPHome's main component without replacing EXTRA_COMPONENT_DIRS.
    esp32.add_idf_component(name="coaptic_libcoap_benchmark",
                            path=str(Path(__file__).resolve().parent / "coaptic_libcoap_benchmark"))
    for name, value in {
        "CONFIG_COAP_CLIENT_SUPPORT": True,
        "CONFIG_COAP_SERVER_SUPPORT": config["role"] == "server",
        "CONFIG_COAP_MBEDTLS_PSK": False,
        "CONFIG_COAP_MBEDTLS_PKI": False,
        "CONFIG_COAP_OSCORE_SUPPORT": False,
        "CONFIG_COAP_TCP_SUPPORT": False,
        "CONFIG_COAP_WEBSOCKETS": False,
        "CONFIG_COAP_DEBUGGING": False,
    }.items():
        esp32.add_idf_sdkconfig_option(name, value)
    if config["role"] == "server":
        cg.add_define("LIBCOAP_BENCH_SERVER")
