use std::fmt;

use serde::Serialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::VaultError;
use crate::totp::parse_totp_input;
use crate::vault::{ItemType, LoginData, VaultItem};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ParsedCsvRow {
    pub title: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub totp_raw: Option<String>,
}

impl fmt::Debug for ParsedCsvRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedCsvRow")
            .field("title", &self.title)
            .field("url", &self.url)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("notes", &"[REDACTED]")
            .field("has_totp", &self.totp_raw.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportPreviewRow {
    pub title: String,
    pub username: String,
    pub url: String,
    pub has_password: bool,
    pub has_totp: bool,
    pub totp_invalid: bool,
    pub duplicate: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportPreview {
    pub total_rows: usize,
    pub new_count: usize,
    pub duplicate_count: usize,
    pub skipped_count: usize,
    pub invalid_totp_count: usize,
    pub rows: Vec<ImportPreviewRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportResult {
    pub imported: usize,
    pub skipped_duplicates: usize,
    pub skipped_invalid: usize,
}

/// RFC 4180 compliant CSV parser handling UTF-8 BOM, quoted commas, escaped quotes (`""`), and multiline fields.
pub fn parse_csv_records(raw: &str) -> Vec<Vec<String>> {
    let input = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' if field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|c| !c.trim().is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|c| !c.trim().is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(ch),
            }
        }
    }

    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if row.iter().any(|c| !c.trim().is_empty()) {
            records.push(row);
        }
    }

    records
}

fn derive_title_from_url(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .split(':')
        .next()
        .unwrap_or(without_scheme);
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

fn find_col(headers: &[String], candidates: &[&str]) -> Option<usize> {
    for candidate in candidates {
        if let Some(idx) = headers.iter().position(|h| h == candidate) {
            return Some(idx);
        }
    }
    None
}

/// Parses a Chrome / Edge / Brave / Firefox / Bitwarden CSV export into normalized login records.
pub fn parse_browser_csv(csv_text: &str) -> Result<(Vec<ParsedCsvRow>, usize), VaultError> {
    let records = parse_csv_records(csv_text);
    if records.is_empty() {
        return Err(VaultError::InvalidInput("CSV file is empty".into()));
    }

    let headers: Vec<String> = records[0]
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let name_col = find_col(&headers, &["name", "title", "service", "label"]);
    let url_col = find_col(&headers, &["url", "login_uri", "website", "uri", "origin"]);
    let user_col = find_col(&headers, &["username", "login_username", "user", "email"]);
    let pass_col = find_col(&headers, &["password", "login_password", "pass"]);
    let note_col = find_col(&headers, &["note", "notes", "extra", "comment"]);
    let totp_col = find_col(&headers, &["login_totp", "totp", "otp"]);

    if pass_col.is_none() && user_col.is_none() {
        return Err(VaultError::InvalidInput(
            "Unrecognized CSV format: missing 'username' / 'password' columns (expected Chrome/Edge export)".into(),
        ));
    }

    let get_cell = |row: &[String], col: Option<usize>| -> String {
        col.and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };

    let mut parsed = Vec::new();
    let mut skipped = 0usize;

    for row in records.iter().skip(1) {
        let url = get_cell(row, url_col);
        let username = get_cell(row, user_col);
        let password = get_cell(row, pass_col);
        let notes = get_cell(row, note_col);
        let raw_name = get_cell(row, name_col);
        let totp_cell = get_cell(row, totp_col);

        let title = if !raw_name.is_empty() {
            raw_name
        } else {
            let from_url = derive_title_from_url(&url);
            if !from_url.is_empty() {
                from_url
            } else if !username.is_empty() {
                username.clone()
            } else {
                String::new()
            }
        };

        if title.is_empty() || (username.is_empty() && password.is_empty()) {
            skipped += 1;
            continue;
        }

        parsed.push(ParsedCsvRow {
            title,
            url,
            username,
            password,
            notes,
            totp_raw: if totp_cell.is_empty() {
                None
            } else {
                Some(totp_cell)
            },
        });
    }

    Ok((parsed, skipped))
}

fn normalize_url_key(url: &str) -> String {
    derive_title_from_url(url).to_ascii_lowercase()
}

pub fn is_duplicate(existing_items: &[VaultItem], row: &ParsedCsvRow) -> bool {
    let row_user = row.username.trim().to_ascii_lowercase();
    let row_host = normalize_url_key(&row.url);
    let row_title = row.title.trim().to_ascii_lowercase();

    existing_items.iter().any(|item| {
        if item.item_type != ItemType::Login {
            return false;
        }
        let Some(ref login) = item.login else {
            return false;
        };
        if login.password != row.password {
            return false;
        }
        if login.username.trim().to_ascii_lowercase() != row_user {
            return false;
        }

        let title_matches = item.title.trim().to_ascii_lowercase() == row_title;
        let url_matches = !row_host.is_empty()
            && login
                .urls
                .iter()
                .any(|u| normalize_url_key(u) == row_host);
        title_matches || url_matches
    })
}

fn rows_match(a: &ParsedCsvRow, b: &ParsedCsvRow) -> bool {
    if a.password != b.password {
        return false;
    }
    if a.username.trim().to_ascii_lowercase() != b.username.trim().to_ascii_lowercase() {
        return false;
    }
    let a_title = a.title.trim().to_ascii_lowercase();
    let b_title = b.title.trim().to_ascii_lowercase();
    let a_host = normalize_url_key(&a.url);
    let b_host = normalize_url_key(&b.url);
    a_title == b_title || (!a_host.is_empty() && a_host == b_host)
}

pub fn build_import_preview(
    csv_text: &str,
    existing_items: &[VaultItem],
) -> Result<ImportPreview, VaultError> {
    let (rows, skipped_count) = parse_browser_csv(csv_text)?;
    let mut new_count = 0usize;
    let mut duplicate_count = 0usize;
    let mut invalid_totp_count = 0usize;
    let mut preview_rows = Vec::with_capacity(rows.len());
    let mut seen_new_rows: Vec<&ParsedCsvRow> = Vec::new();

    for row in &rows {
        let dup = is_duplicate(existing_items, row)
            || seen_new_rows.iter().any(|prev| rows_match(prev, row));
        if dup {
            duplicate_count += 1;
        } else {
            new_count += 1;
            seen_new_rows.push(row);
        }

        let (has_totp, totp_invalid) = match row.totp_raw.as_deref() {
            Some(raw) => match parse_totp_input(raw) {
                Ok(_) => (true, false),
                Err(_) => {
                    invalid_totp_count += 1;
                    (false, true)
                }
            },
            None => (false, false),
        };

        preview_rows.push(ImportPreviewRow {
            title: row.title.clone(),
            username: row.username.clone(),
            url: row.url.clone(),
            has_password: !row.password.is_empty(),
            has_totp,
            totp_invalid,
            duplicate: dup,
        });
    }

    Ok(ImportPreview {
        total_rows: rows.len() + skipped_count,
        new_count,
        duplicate_count,
        skipped_count,
        invalid_totp_count,
        rows: preview_rows,
    })
}

pub fn row_to_vault_item(mut row: ParsedCsvRow, category: Option<String>) -> VaultItem {
    let totp = row
        .totp_raw
        .as_deref()
        .and_then(|raw| parse_totp_input(raw).ok());

    let url = std::mem::take(&mut row.url);
    VaultItem {
        id: String::new(),
        item_type: ItemType::Login,
        title: std::mem::take(&mut row.title),
        category,
        tags: vec!["imported".to_string()],
        favorite: false,
        notes: std::mem::take(&mut row.notes),
        custom_fields: Vec::new(),
        login: Some(LoginData {
            username: std::mem::take(&mut row.username),
            password: std::mem::take(&mut row.password),
            urls: if url.is_empty() {
                Vec::new()
            } else {
                vec![url]
            },
            totp,
        }),
        created_at: 0,
        updated_at: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chrome_edge_csv_with_bom_quotes_and_multiline_notes() {
        let csv = "\u{feff}name,url,username,password,note\r\n\
GitHub,https://github.com/login,ferry@example.com,\"P@ss,word\"\"123\",\"Line 1\nLine 2\"\r\n\
,https://www.cloudflare.com/login,admin@site.io,Secret99!,\r\n\
,,,\r\n";

        let (rows, skipped) = parse_browser_csv(csv).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(skipped, 0);

        assert_eq!(rows[0].title, "GitHub");
        assert_eq!(rows[0].password, "P@ss,word\"123");
        assert_eq!(rows[0].notes, "Line 1\nLine 2");

        // Empty name derived from hostname without www.
        assert_eq!(rows[1].title, "cloudflare.com");
        assert_eq!(rows[1].username, "admin@site.io");
    }

    #[test]
    fn detects_duplicates_accurately() {
        let existing = vec![row_to_vault_item(
            ParsedCsvRow {
                title: "GitHub".to_string(),
                url: "https://github.com".to_string(),
                username: "ferry@example.com".to_string(),
                password: "MyPassword123".to_string(),
                notes: String::new(),
                totp_raw: None,
            },
            Some("Imported".to_string()),
        )];

        let csv = "name,url,username,password,note\n\
GitHub,https://github.com/login,FERRY@example.com,MyPassword123,\n\
GitHub Work,https://github.com/login,work@company.com,OtherPass456,\n\
Stripe,https://dashboard.stripe.com,ferry@example.com,StripePass!,\n";

        let preview = build_import_preview(csv, &existing).unwrap();
        assert_eq!(preview.duplicate_count, 1);
        assert_eq!(preview.new_count, 2);
        assert!(preview.rows[0].duplicate);
        assert!(!preview.rows[1].duplicate);
        assert!(!preview.rows[2].duplicate);
    }

    #[test]
    fn rejects_invalid_csv_headers() {
        let csv = "foo,bar,baz\n1,2,3\n";
        assert!(matches!(
            parse_browser_csv(csv),
            Err(VaultError::InvalidInput(_))
        ));
    }

    #[test]
    fn preview_detects_intra_csv_duplicates_and_invalid_totp() {
        let csv = "name,url,username,password,note,totp\n\
GitHub,https://github.com/login,ferry@example.com,SamePass!1,,JBSWY3DPEHPK3PXP\n\
GitHub,https://github.com/settings,FERRY@example.com,SamePass!1,,\n\
Bad2FA,https://bad2fa.example.com,u@e.com,Pass2!,,NOT-VALID-0189!\n";

        let preview = build_import_preview(csv, &[]).unwrap();
        assert_eq!(preview.new_count, 2);
        assert_eq!(preview.duplicate_count, 1);
        assert_eq!(preview.invalid_totp_count, 1);
        assert!(!preview.rows[0].duplicate);
        assert!(preview.rows[0].has_totp);
        assert!(!preview.rows[0].totp_invalid);
        assert!(preview.rows[1].duplicate);
        assert!(!preview.rows[2].has_totp);
        assert!(preview.rows[2].totp_invalid);
    }
}
