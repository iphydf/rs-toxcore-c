/// Columns or rows for a count. Past `u16::MAX` is off any screen.
pub fn cells(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}
