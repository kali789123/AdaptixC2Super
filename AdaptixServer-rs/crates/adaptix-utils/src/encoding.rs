pub fn convert_cp_to_utf8(input: &[u8], code_page: u16) -> String {
    if code_page == 65001 || code_page == 0 {
        return String::from_utf8_lossy(input).into_owned();
    }
    if let Some(enc) = codepage::to_encoding(code_page) {
        let (cow, _, _) = enc.decode(input);
        return cow.into_owned();
    }
    String::from_utf8_lossy(input).into_owned()
}

pub fn convert_utf8_to_cp(input: &str, code_page: u16) -> Vec<u8> {
    if code_page == 65001 || code_page == 0 {
        return input.as_bytes().to_vec();
    }
    if let Some(enc) = codepage::to_encoding(code_page) {
        let (cow, _, _) = enc.encode(input);
        return cow.into_owned();
    }
    input.as_bytes().to_vec()
}
