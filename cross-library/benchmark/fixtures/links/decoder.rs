//! One isolated, unmodified link parser module. Input and output contain only public fixture data.
extern crate alloc;

use std::io::{self, Read};
use std::process::ExitCode;

#[path = "__VERIFIED_SOURCE__"]
pub mod links;

fn text(value: &str) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(2 * value.len());
    for byte in value.bytes() {
        write!(result, "{byte:02x}").expect("formatting into String");
    }
    result
}

fn attribute(name: &str, value: Option<&str>) {
    match value {
        None => println!("F\t{}", text(name)),
        Some(s) => println!("V\t{}\t{}", text(name), text(s)),
    }
}

#[cfg(coaptic)]
fn parse(input: &str) -> Result<(), ()> {
    for item in links::parse(input) {
        let link = item.map_err(|_| ())?;
        println!("T\t{}", text(link.target()));
        for attr in link.attributes() {
            let decoded: Option<String> = attr.value.map(|v| v.chars().collect());
            attribute(attr.name, decoded.as_deref());
        }
    }
    Ok(())
}

#[cfg(coap_lite)]
fn parse(input: &str) -> Result<(), ()> {
    for item in links::LinkFormatParser::new(input) {
        let (target, attrs) = item.map_err(|_| ())?;
        println!("T\t{}", text(target));
        for (key, value) in attrs {
            // The absence of '=' is represented by empty unquoted input.
            // The two quote characters of an empty string remain in the raw view.
            let bare = value.clone().into_raw_str().is_empty();
            let decoded = value.to_cow();
            attribute(key, (!bare).then_some(decoded.as_ref()));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut input = String::new();
    if io::stdin().take(512).read_to_string(&mut input).is_err() || input.len() >= 512 {
        return ExitCode::from(3);
    }
    let Ok(ticket) = std::env::var("LINK_RECEIPT") else {
        return ExitCode::from(3);
    };
    println!("R\t{ticket}\t{}", text(&input));
    if parse(&input).is_err() {
        println!("REJECT");
        return ExitCode::from(2);
    }
    println!("END");
    ExitCode::SUCCESS
}
