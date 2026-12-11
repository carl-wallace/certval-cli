//! What validates certificates: trust anchors from files, a CBOR trust anchor store or a store
//! compiled into the binary, intermediates, CRLs and path validation settings, shared by `verify`
//! and `cms verify`.

use certval::*;
use certval_stores_core::{prepare_certval_environment, TrustStoreProvider};

use crate::input::{read_certs, read_der};
use crate::Result;

/// The stores this binary contains.
pub fn providers() -> Vec<&'static dyn TrustStoreProvider> {
    vec![
        certval_stores_fpki::provider(),
        certval_stores_webpki_root_certs::provider(),
    ]
}

/// Prints the stores this binary contains.
pub fn list_stores() {
    for provider in providers() {
        for entry in provider.entries() {
            let cas = if entry.cert_store_cbor.is_some() {
                "with CA store"
            } else {
                "anchors only"
            };
            println!(
                "{:<20} {:>4} anchors, {cas:<13} {}",
                entry.id,
                entry.roots.len(),
                entry.label
            );
        }
    }
}

/// The path validation settings in `file`, or with none, the defaults with revocation checking
/// off.
pub fn settings(file: Option<&str>) -> Result<CertificationPathSettings> {
    match file {
        Some(file) => {
            if !std::path::Path::new(file).exists() {
                return Err(format!("settings file not found: {file}").into());
            }
            Ok(read_settings(&Some(file.to_string()))?)
        }
        None => {
            let mut cps = CertificationPathSettings::default();
            cps.set_check_revocation_status(false);
            Ok(cps)
        }
    }
}

/// Adds trust anchors, from `anchors` and `ta_cbor` or from `store`, intermediates from the store,
/// `cbor` and `chain`, and CRLs from `crls` to `pe`. Returns whether the store holds anchors only.
///
/// The intermediates go into one certificate source. Partial paths are extended, not found again,
/// when they join a source whose anchors are already registered: the store's, with `cbor` merged
/// into it and `chain` added. Without a store, the anchors are new to `cbor`'s partial paths, so
/// they are all found again.
#[allow(clippy::too_many_arguments)]
pub fn add_trust(
    pe: &mut PkiEnvironment,
    cps: &CertificationPathSettings,
    anchors: &[String],
    ta_cbor: Option<&str>,
    store: Option<&str>,
    cbor: Option<&str>,
    chain: &[String],
    crls: &[String],
) -> Result<bool> {
    let mut anchors_only = false;
    if let Some(store) = store {
        let Some(entry) = providers()
            .iter()
            .flat_map(|p| p.entries())
            .find(|e| e.id == store)
        else {
            return Err(format!("unknown store {store}; --list-stores prints the ids").into());
        };
        anchors_only = entry.cert_store_cbor.is_none();
        prepare_certval_environment(&providers(), pe, store)?;
    } else {
        let mut ta_source = match ta_cbor {
            Some(file) => TaSource::new_from_cbor(&read_file(file)?)
                .map_err(|e| format!("{file}: not a CBOR trust anchor store: {e}"))?,
            None => TaSource::new(),
        };
        for file in anchors {
            for (i, bytes) in read_certs(file)?.into_iter().enumerate() {
                ta_source.push(CertFile {
                    filename: format!("{file}#{i}"),
                    bytes,
                });
            }
        }
        ta_source.initialize()?;
        pe.add_trust_anchor_source(Box::new(ta_source));
    }

    // The --chain certificates join the store's certificate source, when the store set one, so a
    // path may run through both: partial paths are found within one source. Without a store's
    // source a new one is registered, even when --chain names nothing: path building runs only
    // through certificate sources, so without one a target issued directly by an anchor would
    // find no path.
    let mut cert_source = pe.take_certificate_source().unwrap_or_default();
    if let Some(file) = cbor {
        let ca_store = CertSource::new_from_cbor(&read_file(file)?)
            .map_err(|e| format!("{file}: not a CBOR CA store: {e}"))?;
        if store.is_some() {
            // The anchors are the store's, already registered, so the CA store's certificates join
            // the store's source and its partial paths are extended below.
            cert_source.merge(&ca_store);
        } else {
            // The anchors came from --anchor or --ta-cbor, and the CA store's partial paths were
            // found against whatever anchors it was made with, so they are all found again below.
            cert_source = ca_store;
            cert_source.clear_paths();
        }
    }
    for file in chain {
        for (i, bytes) in read_certs(file)?.into_iter().enumerate() {
            cert_source.push(CertFile {
                filename: format!("{file}#{i}"),
                bytes,
            });
        }
    }
    cert_source.initialize(cps)?;
    // The anchors are registered by now. A store's partial paths are extended with those through
    // the --chain certificates; a new source has all of its partial paths found.
    cert_source.expand_partial_paths(pe, cps);
    pe.set_certificate_source(cert_source);

    if !crls.is_empty() {
        let crl_source = MemoryCrlSource::new();
        for file in crls {
            if !crl_source.add(&read_der(file)?) {
                return Err(format!("{file}: not a CRL").into());
            }
        }
        pe.add_crl_source(Box::new(crl_source));
    }
    Ok(anchors_only)
}
/// The bytes of `file`, with its name in the error.
fn read_file(file: &str) -> Result<Vec<u8>> {
    std::fs::read(file).map_err(|e| format!("{file}: {e}").into())
}
