use std::io::{BufRead, Read};

use antivirus_domain::detection::ThreatScore;
use antivirus_domain::file::{FileHash, HashAlgorithm};
use antivirus_domain::signature::Signature;

use super::ImportError;

/// Longueur maximale d'une ligne (sans le retour à la ligne).
pub const MAX_LINE_LEN: usize = 1024;
/// Taille maximale du fichier lu.
pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Nombre maximal de rejets détaillés (le compteur reste exact).
pub const MAX_REPORTED_REJECTIONS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedLine {
    pub line: u64,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct ParsedList {
    pub signatures: Vec<Signature>,
    pub rejected: Vec<RejectedLine>,
    pub rejected_count: u64,
}

enum LineRead {
    Eof,
    Line,
    TooLong,
}

/// Lit au plus `MAX_LINE_LEN + 1` octets et vérifie la taille totale lue.
fn read_chunk<R: BufRead>(
    input: &mut R,
    buf: &mut Vec<u8>,
    total: &mut u64,
) -> Result<usize, ImportError> {
    let n = input
        .by_ref()
        .take(MAX_LINE_LEN as u64 + 1)
        .read_until(b'\n', buf)
        .map_err(|e| ImportError::Io(e.to_string()))?;
    *total += n as u64;
    if *total > MAX_INPUT_BYTES {
        return Err(ImportError::InputTooLarge {
            limit: MAX_INPUT_BYTES,
        });
    }
    Ok(n)
}

/// Lit une ligne sans jamais en garder plus de `MAX_LINE_LEN + 1` octets en mémoire.
/// Une ligne trop longue est lue jusqu'à son retour à la ligne puis jetée.
fn read_line<R: BufRead>(
    input: &mut R,
    buf: &mut Vec<u8>,
    total: &mut u64,
) -> Result<LineRead, ImportError> {
    buf.clear();
    let n = read_chunk(input, buf, total)?;
    if n == 0 {
        return Ok(LineRead::Eof);
    }
    if n <= MAX_LINE_LEN || buf.ends_with(b"\n") {
        return Ok(LineRead::Line);
    }
    let mut sink = Vec::new();
    loop {
        sink.clear();
        let m = read_chunk(input, &mut sink, total)?;
        if m == 0 || sink.ends_with(b"\n") {
            break;
        }
    }
    Ok(LineRead::TooLong)
}

/// Analyse une liste de signatures (voir ADR-013).
pub fn parse_signature_list<R: BufRead>(mut input: R) -> Result<ParsedList, ImportError> {
    let mut parsed = ParsedList::default();
    let mut buf = Vec::with_capacity(MAX_LINE_LEN + 1);
    let mut total = 0u64;
    let mut line_no = 0u64;

    loop {
        let outcome = match read_line(&mut input, &mut buf, &mut total)? {
            LineRead::Eof => break,
            LineRead::TooLong => Err(format!("ligne trop longue (plus de {MAX_LINE_LEN} octets)")),
            LineRead::Line => decode(&buf),
        };
        line_no += 1;
        match outcome {
            Ok(Some(signature)) => parsed.signatures.push(signature),
            Ok(None) => {}
            Err(reason) => {
                parsed.rejected_count += 1;
                if parsed.rejected.len() < MAX_REPORTED_REJECTIONS {
                    parsed.rejected.push(RejectedLine {
                        line: line_no,
                        reason,
                    });
                }
            }
        }
    }
    Ok(parsed)
}

fn decode(bytes: &[u8]) -> Result<Option<Signature>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "UTF-8 invalide".to_string())?;
    let line = text.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    parse_line(line).map(Some)
}

/// Extrait le prochain mot (séparé par des blancs) et avance `rest` après lui.
fn next_token<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let text = rest.trim_start();
    if text.is_empty() {
        return None;
    }
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    let (token, tail) = text.split_at(end);
    *rest = tail.trim_start();
    Some(token)
}

/// Les messages d'erreur ne recopient jamais le contenu brut : `{:?}` échappe
/// les caractères de contrôle pour les éléments cités.
fn parse_line(line: &str) -> Result<Signature, String> {
    let mut rest = line;
    let algorithm = next_token(&mut rest).ok_or("ligne vide")?;
    if !algorithm.eq_ignore_ascii_case("sha256") {
        return Err(format!("algorithme non pris en charge : {algorithm:?}"));
    }
    let hex = next_token(&mut rest).ok_or("empreinte manquante")?;
    let hash = FileHash::from_hex(HashAlgorithm::Sha256, hex)
        .map_err(|e| format!("empreinte invalide : {e}"))?;

    let raw_score = next_token(&mut rest).ok_or("score manquant")?;
    let value: u8 = raw_score
        .parse()
        .map_err(|_| "score invalide (entier 0-100 attendu)")?;
    let score = ThreatScore::new(value).map_err(|e| e.to_string())?;

    let name = rest;
    if name.chars().any(char::is_control) {
        return Err("le nom de la menace contient un caractère de contrôle".to_string());
    }
    Signature::new(hash, name, score).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use super::*;

    fn hex(i: u32) -> String {
        format!("{i:064x}")
    }

    fn line(i: u32) -> String {
        format!("sha256 {} 80 Test.Threat{i}\n", hex(i))
    }

    fn parse(text: &str) -> ParsedList {
        parse_signature_list(text.as_bytes()).unwrap()
    }

    #[test]
    fn parses_a_valid_line() {
        let p = parse(&line(1));
        assert_eq!(p.rejected_count, 0);
        assert_eq!(p.signatures.len(), 1);
        let s = &p.signatures[0];
        assert_eq!(s.threat_name(), "Test.Threat1");
        assert_eq!(s.score().value(), 80);
        assert_eq!(s.hash().to_hex(), hex(1));
        assert_eq!(s.hash().algorithm(), HashAlgorithm::Sha256);
    }

    #[test]
    fn tolerates_case_whitespace_crlf_and_missing_final_newline() {
        let text = format!(
            "SHA256\t{}   55\t Name with spaces \r\nsha256 {} 10 Last.Without.Newline",
            hex(255).to_uppercase(),
            hex(2)
        );
        let p = parse(&text);
        assert_eq!(p.rejected_count, 0);
        assert_eq!(p.signatures.len(), 2);
        assert_eq!(p.signatures[0].threat_name(), "Name with spaces");
        assert_eq!(p.signatures[0].hash().to_hex(), hex(255));
        assert_eq!(p.signatures[1].threat_name(), "Last.Without.Newline");
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let p = parse(&format!("# commentaire\n\n   \n{}", line(1)));
        assert_eq!(p.signatures.len(), 1);
        assert_eq!(p.rejected_count, 0);
    }

    #[test]
    fn rejection_reports_the_right_line_number() {
        let text = format!("# c\n\n{}garbage\n{}bad bad\n", line(1), line(2));
        let p = parse(&text);
        assert_eq!(p.signatures.len(), 2);
        let lines: Vec<u64> = p.rejected.iter().map(|r| r.line).collect();
        assert_eq!(lines, vec![4, 6]);
    }

    #[test]
    fn rejects_unsupported_algorithm() {
        let text = format!("md5 {} 50 X\nblake3 {} 50 X\n", hex(1), hex(1));
        let p = parse(&text);
        assert_eq!(p.signatures.len(), 0);
        assert_eq!(p.rejected_count, 2);
        assert!(p.rejected[0].reason.contains("md5"));
    }

    #[test]
    fn rejects_bad_hash() {
        let text = format!("sha256 abcd 50 X\nsha256 {} 50 X\n", "z".repeat(64));
        let p = parse(&text);
        assert_eq!(p.signatures.len(), 0);
        assert_eq!(p.rejected_count, 2);
    }

    #[test]
    fn rejects_bad_score() {
        let text: String = ["101", "300", "-1", "abc", "1.5"]
            .iter()
            .map(|s| format!("sha256 {} {s} X\n", hex(1)))
            .collect();
        let p = parse(&text);
        assert_eq!(p.signatures.len(), 0);
        assert_eq!(p.rejected_count, 5);
    }

    #[test]
    fn rejects_missing_fields() {
        let text = format!("sha256\nsha256 {}\nsha256 {} 50\n", hex(1), hex(1));
        let p = parse(&text);
        assert_eq!(p.signatures.len(), 0);
        assert_eq!(p.rejected_count, 3);
    }

    #[test]
    fn rejects_control_characters_in_the_name() {
        let text = format!(
            "sha256 {0} 50 Bad\u{1b}[31mName\nsha256 {0} 50 Bad\tName\n",
            hex(1)
        );
        let p = parse(&text);
        assert_eq!(p.signatures.len(), 0);
        assert_eq!(p.rejected_count, 2);
        assert!(p.rejected.iter().all(|r| !r.reason.contains('\u{1b}')));
    }

    #[test]
    fn rejects_invalid_utf8_without_losing_other_lines() {
        let mut data = line(1).into_bytes();
        data.extend_from_slice(b"sha256 \xff\xfe 50 X\n");
        data.extend(line(2).into_bytes());
        let p = parse_signature_list(&data[..]).unwrap();
        assert_eq!(p.signatures.len(), 2);
        assert_eq!(p.rejected_count, 1);
        assert_eq!(p.rejected[0].line, 2);
    }

    #[test]
    fn too_long_line_is_rejected_and_the_next_line_still_parsed() {
        let long = format!("sha256 {} 50 {}\n", hex(1), "a".repeat(5000));
        let p = parse(&format!("{}{long}{}", line(1), line(2)));
        assert_eq!(p.signatures.len(), 2);
        assert_eq!(p.rejected_count, 1);
        assert_eq!(p.rejected[0].line, 2);
        assert!(p.rejected[0].reason.contains("trop longue"));
    }

    #[test]
    fn line_length_limit_is_exact() {
        let head = format!("sha256 {} 50 ", hex(1));
        let exact = format!("{head}{}\n", "a".repeat(MAX_LINE_LEN - head.len()));
        let over = format!("{head}{}\n", "a".repeat(MAX_LINE_LEN - head.len() + 1));

        let ok = parse(&exact);
        assert_eq!((ok.signatures.len(), ok.rejected_count), (1, 0));
        let ko = parse(&over);
        assert_eq!((ko.signatures.len(), ko.rejected_count), (0, 1));
    }

    #[test]
    fn input_above_the_limit_is_a_fatal_error() {
        // Flux sans fin ni retour à la ligne : jamais plus de MAX_INPUT_BYTES lus.
        let endless = BufReader::new(std::io::repeat(b'a').take(MAX_INPUT_BYTES + 4096));
        assert_eq!(
            parse_signature_list(endless).err(),
            Some(ImportError::InputTooLarge {
                limit: MAX_INPUT_BYTES
            })
        );
    }

    #[test]
    fn rejected_details_are_capped_but_the_counter_is_exact() {
        let p = parse(&"garbage\n".repeat(150));
        assert_eq!(p.rejected_count, 150);
        assert_eq!(p.rejected.len(), MAX_REPORTED_REJECTIONS);
        assert_eq!(p.rejected.last().map(|r| r.line), Some(100));
    }

    #[test]
    fn parses_thousands_of_lines() {
        let text: String = (0..5000).map(line).collect();
        let p = parse(&text);
        assert_eq!(p.signatures.len(), 5000);
        assert_eq!(p.rejected_count, 0);
        assert_eq!(p.signatures[4999].threat_name(), "Test.Threat4999");
    }
}
