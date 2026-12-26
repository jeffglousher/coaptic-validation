    // Suite observer only. The native API returns the two OSCORE exports.
    // RFC 8613 section 3.2.1, AES-CCM-16-64-128, absent ID Context.
    let hk = hkdf::Hkdf::<Sha256>::new(Some(&keys.master_salt), &keys.master_secret);
    let derive = |id: u8| -> Check<[u8; 16]> {
        let info = [0x85, 0x41, id, 0xf6, 10, 0x63, b'K', b'e', b'y', 16];
        let mut out = [0u8; 16];
        hk.expand(&info, &mut out).map_err(|_| "key")?;
        Ok(out)
    };
    let tx = derive(sender)?;
    let rx = derive(recipient)?;
    let mut iv = [0u8; 13];
    hk.expand(&[0x85, 0x40, 0xf6, 10, 0x62, b'I', b'V', 13], &mut iv)
        .map_err(|_| "iv")?;
    if tx == rx || tx == [0; 16] || rx == [0; 16] || iv == [0; 13] {
        return Err("context");
    }
    output(format_args!(
        "{{\"complete\":true,\"method\":3,\"suite\":2,\"message4\":true,\
         \"sender_id\":\"{sender:02x}\",\"recipient_id\":\"{recipient:02x}\",\
         \"tx\":\"{:x}\",\"rx\":\"{:x}\",\"iv\":\"{:x}\"}}",
        Sha256::digest(tx),
        Sha256::digest(rx),
        Sha256::digest(iv)
    ))
