//! A declared licence is kept whole when it is a valid SPDX expression, and is otherwise
//! `Undetermined`: no alias, case or deprecated identifier is ever corrected (VFR-14).

use crate::contract::Licence;

pub fn declared(text: Option<&str>) -> Licence {
    let Some(text) = text.map(str::trim).filter(|text| !text.is_empty()) else {
        return Licence::Undetermined;
    };
    match spdx::Expression::parse_mode(text, spdx::ParseMode::STRICT) {
        Ok(_) => Licence::Expression(text.to_owned()),
        Err(_) => Licence::Undetermined,
    }
}
