//! Read-only Samba `ldapsam` support: synthesises `sambaSamAccount` and `sambaDomain`
//! data from Samba applications and their NT-hashed passwords for `idm_samba_hash_readers`.
//! See book/src/integrations/samba.md.

use crate::prelude::*;
use ldap3_proto::simple::*;

/// Samba's algorithmic RID mapping, which must match `algorithmic rid base` in smb.conf.
pub(crate) const SAMBA_ALGORITHMIC_RID_BASE: u32 = 1000;
const SAMBA_DOMAIN_USERS_RID: u32 = 513;
/// "Normal user account" with no other flag; Samba expects this exact width.
const SAMBA_ACCT_FLAGS_USER: &str = "[U          ]";

const OC_SAMBA_SAM_ACCOUNT: &str = "sambasamaccount";
const OC_SAMBA_DOMAIN: &str = "sambadomain";
const ATTR_LDAP_OBJECTCLASS: &str = "objectclass";
const ATTR_LDAP_SAMBA_SID: &str = "sambasid";
const ATTR_LDAP_SAMBA_DOMAIN_NAME: &str = "sambadomainname";

#[derive(Debug, Clone)]
pub(crate) struct SambaApplication {
    pub uuid: Uuid,
    pub domain_sid: String,
    pub domain_name: String,
}

/// The search filter once Samba-only constructs have been mapped onto kanidm attributes.
pub(crate) struct SambaFilter {
    pub filter: LdapFilter,
    /// Only entries carrying Samba attributes may be returned.
    pub require_samba_account: bool,
    /// The search targets the `sambaDomain` entry, restricted to these names when non-empty.
    pub domain_lookup: Option<Vec<String>>,
}

pub(crate) fn is_samba_reader(ident: &Identity) -> bool {
    ident
        .get_memberof()
        .is_some_and(|mo| mo.contains(&UUID_IDM_SAMBA_HASH_READERS))
}

/// Picks the Samba application targeted by the search: the one named in the base DN
/// (`app=<name>,<basedn>`), or the only Samba application when there is a single one.
pub(crate) fn resolve_samba_application(
    qs: &mut QueryServerReadTransaction,
    app_name: Option<&str>,
) -> Result<Option<SambaApplication>, OperationError> {
    let mut clauses = vec![
        f_eq(Attribute::Class, EntryClass::Application.into()),
        f_pres(Attribute::SambaDomainSid),
    ];
    if let Some(name) = app_name {
        clauses.push(f_eq(Attribute::Name, PartialValue::new_iname(name)));
    }
    let entries = qs.internal_search(filter!(f_and(clauses)))?;

    let entry = match entries.as_slice() {
        [entry] => entry,
        [] => return Ok(None),
        _ => {
            warn!("Several Samba applications exist: put app=<name> in the Samba ldap suffix");
            return Ok(None);
        }
    };
    let Some(domain_sid) = entry.get_ava_single_utf8(Attribute::SambaDomainSid) else {
        return Ok(None);
    };
    let domain_name = entry
        .get_ava_single_utf8(Attribute::SambaDomainName)
        .map(str::to_string)
        .or_else(|| {
            entry
                .get_ava_single_iname(Attribute::Name)
                .map(str::to_uppercase)
        })
        .unwrap_or_default();

    Ok(Some(SambaApplication {
        uuid: entry.get_uuid(),
        domain_sid: domain_sid.to_string(),
        domain_name,
    }))
}

fn sid_to_gidnumber(sid: &str, domain_sid: &str) -> Option<u32> {
    let rid: u32 = sid
        .strip_prefix(domain_sid)?
        .strip_prefix('-')?
        .parse()
        .ok()?;
    let offset = rid.checked_sub(SAMBA_ALGORITHMIC_RID_BASE)?;
    // Even RIDs are groups in the algorithmic mapping.
    (offset % 2 == 0).then_some(offset / 2)
}

fn never_matches() -> LdapFilter {
    LdapFilter::Equality(
        Attribute::Uuid.to_string(),
        "00000000-0000-0000-0000-000000000000".to_string(),
    )
}

/// Maps the Samba object classes and attributes used in Samba's searches onto
/// the kanidm attributes they are derived from.
pub(crate) fn rewrite_filter(filter: &LdapFilter, app: &SambaApplication) -> SambaFilter {
    let mut require_samba_account = false;
    let mut domain_lookup = None;
    let filter = rewrite(filter, app, &mut require_samba_account, &mut domain_lookup);
    SambaFilter {
        filter,
        require_samba_account,
        domain_lookup,
    }
}

fn rewrite(
    filter: &LdapFilter,
    app: &SambaApplication,
    require_samba_account: &mut bool,
    domain_lookup: &mut Option<Vec<String>>,
) -> LdapFilter {
    let recurse =
        |f: &LdapFilter, req: &mut bool, dom: &mut Option<Vec<String>>| rewrite(f, app, req, dom);
    match filter {
        LdapFilter::And(fs) => LdapFilter::And(
            fs.iter()
                .map(|f| recurse(f, require_samba_account, domain_lookup))
                .collect(),
        ),
        LdapFilter::Or(fs) => LdapFilter::Or(
            fs.iter()
                .map(|f| recurse(f, require_samba_account, domain_lookup))
                .collect(),
        ),
        LdapFilter::Not(f) => {
            LdapFilter::Not(Box::new(recurse(f, require_samba_account, domain_lookup)))
        }
        LdapFilter::Equality(attr, value) => {
            let attr = attr.to_lowercase();
            let value_lower = value.to_lowercase();
            if attr == ATTR_LDAP_OBJECTCLASS && value_lower == OC_SAMBA_SAM_ACCOUNT {
                *require_samba_account = true;
                LdapFilter::Equality(
                    Attribute::Class.to_string(),
                    EntryClass::PosixAccount.to_string(),
                )
            } else if attr == ATTR_LDAP_OBJECTCLASS && value_lower == OC_SAMBA_DOMAIN {
                domain_lookup.get_or_insert_with(Vec::new);
                never_matches()
            } else if attr == ATTR_LDAP_SAMBA_DOMAIN_NAME {
                domain_lookup.get_or_insert_with(Vec::new).push(value_lower);
                never_matches()
            } else if attr == ATTR_LDAP_SAMBA_SID {
                match sid_to_gidnumber(value, &app.domain_sid) {
                    Some(gid) => {
                        *require_samba_account = true;
                        LdapFilter::Equality(Attribute::GidNumber.to_string(), gid.to_string())
                    }
                    None => never_matches(),
                }
            } else {
                filter.clone()
            }
        }
        LdapFilter::Present(attr) if attr.to_lowercase().starts_with("samba") => {
            *require_samba_account = true;
            LdapFilter::Present(Attribute::GidNumber.to_string())
        }
        other => other.clone(),
    }
}

fn wanted(all_attrs: bool, l_attrs: &[String], name: &str) -> bool {
    all_attrs || l_attrs.iter().any(|a| a.eq_ignore_ascii_case(name))
}

fn push_attr(attrs: &mut Vec<LdapPartialAttribute>, name: &str, value: String) {
    attrs.push(LdapPartialAttribute {
        atype: name.to_string(),
        vals: vec![value.into_bytes()],
    });
}

fn add_object_class(entry: &mut LdapSearchResultEntry, object_class: &str) {
    if let Some(oc) = entry
        .attributes
        .iter_mut()
        .find(|a| a.atype.eq_ignore_ascii_case(ATTR_LDAP_OBJECTCLASS))
    {
        oc.vals.push(object_class.as_bytes().to_vec());
        return;
    }
    // A "*" search returns kanidm's "class" rather than "objectClass".
    let mut vals: Vec<Vec<u8>> = entry
        .attributes
        .iter()
        .find(|a| a.atype.eq_ignore_ascii_case(Attribute::Class.as_ref()))
        .map(|class| class.vals.clone())
        .unwrap_or_default();
    vals.push(object_class.as_bytes().to_vec());
    entry.attributes.push(LdapPartialAttribute {
        atype: ATTR_LDAP_OBJECTCLASS.to_string(),
        vals,
    });
}

/// Adds the `sambaSamAccount` attributes to a person's result entry. Returns false when
/// the person has no Samba compatible password for this application.
pub(crate) fn extend_with_samba_account(
    qs: &mut QueryServerReadTransaction,
    app: &SambaApplication,
    person: Uuid,
    entry: &mut LdapSearchResultEntry,
    all_attrs: bool,
    l_attrs: &[String],
) -> Result<bool, OperationError> {
    let internal = qs.internal_search_uuid(person)?;
    let Some(gidnumber) = internal.get_ava_single_uint32(Attribute::GidNumber) else {
        return Ok(false);
    };
    let nt_hash = internal
        .get_ava_application_password(Attribute::ApplicationPassword)
        .and_then(|map| map.get(&app.uuid))
        .and_then(|aps| aps.iter().find_map(|ap| ap.nt_hash.clone()));
    let Some(nt_hash) = nt_hash else {
        return Ok(false);
    };

    let rid = u64::from(gidnumber) * 2 + u64::from(SAMBA_ALGORITHMIC_RID_BASE);
    if wanted(all_attrs, l_attrs, ATTR_LDAP_OBJECTCLASS) {
        add_object_class(entry, "sambaSamAccount");
    }
    let values = [
        ("sambaSID", format!("{}-{}", app.domain_sid, rid)),
        (
            "sambaPrimaryGroupSID",
            format!("{}-{}", app.domain_sid, SAMBA_DOMAIN_USERS_RID),
        ),
        ("sambaNTPassword", hex::encode_upper(&nt_hash.hash)),
        ("sambaAcctFlags", SAMBA_ACCT_FLAGS_USER.to_string()),
        // Without it Samba considers the password expired and refuses the logon.
        ("sambaPwdLastSet", nt_hash.set_at.to_string()),
        ("sambaDomainName", app.domain_name.clone()),
    ];
    for (name, value) in values {
        if wanted(all_attrs, l_attrs, name) {
            push_attr(&mut entry.attributes, name, value);
        }
    }
    Ok(true)
}

pub(crate) fn samba_domain_entry(
    app: &SambaApplication,
    basedn: &str,
    names: &[String],
    all_attrs: bool,
    l_attrs: &[String],
) -> Option<LdapSearchResultEntry> {
    if !names.is_empty() && !names.contains(&app.domain_name.to_lowercase()) {
        return None;
    }

    let mut entry = LdapSearchResultEntry {
        dn: format!("sambaDomainName={},{}", app.domain_name, basedn),
        attributes: Vec::new(),
    };
    if wanted(all_attrs, l_attrs, ATTR_LDAP_OBJECTCLASS) {
        add_object_class(&mut entry, "sambaDomain");
    }
    let values = [
        ("sambaDomainName", app.domain_name.clone()),
        ("sambaSID", app.domain_sid.clone()),
        (
            "sambaAlgorithmicRidBase",
            SAMBA_ALGORITHMIC_RID_BASE.to_string(),
        ),
    ];
    for (name, value) in values {
        if wanted(all_attrs, l_attrs, name) {
            push_attr(&mut entry.attributes, name, value);
        }
    }
    Some(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> SambaApplication {
        SambaApplication {
            uuid: Uuid::new_v4(),
            domain_sid: "S-1-5-21-1-2-3".to_string(),
            domain_name: "EXAMPLE".to_string(),
        }
    }

    #[test]
    fn test_sid_to_gidnumber() {
        let app = app();
        assert_eq!(
            sid_to_gidnumber("S-1-5-21-1-2-3-3000", &app.domain_sid),
            Some(1000)
        );
        // Odd offsets are groups, other domains are not ours.
        assert_eq!(
            sid_to_gidnumber("S-1-5-21-1-2-3-3001", &app.domain_sid),
            None
        );
        assert_eq!(
            sid_to_gidnumber("S-1-5-21-9-9-9-3000", &app.domain_sid),
            None
        );
        assert_eq!(
            sid_to_gidnumber("S-1-5-21-1-2-3-500", &app.domain_sid),
            None
        );
    }

    #[test]
    fn test_rewrite_user_lookup() {
        let app = app();
        let filter = LdapFilter::And(vec![
            LdapFilter::Equality("uid".to_string(), "alice".to_string()),
            LdapFilter::Equality("objectClass".to_string(), "sambaSamAccount".to_string()),
        ]);
        let rewritten = rewrite_filter(&filter, &app);
        assert!(rewritten.require_samba_account);
        assert!(rewritten.domain_lookup.is_none());
        assert_eq!(
            rewritten.filter,
            LdapFilter::And(vec![
                LdapFilter::Equality("uid".to_string(), "alice".to_string()),
                LdapFilter::Equality("class".to_string(), "posixaccount".to_string()),
            ])
        );
    }

    #[test]
    fn test_rewrite_domain_lookup() {
        let app = app();
        let filter = LdapFilter::And(vec![
            LdapFilter::Equality("objectClass".to_string(), "sambaDomain".to_string()),
            LdapFilter::Equality("sambaDomainName".to_string(), "Example".to_string()),
        ]);
        let rewritten = rewrite_filter(&filter, &app);
        assert_eq!(rewritten.domain_lookup, Some(vec!["example".to_string()]));

        let entry = samba_domain_entry(
            &app,
            "dc=example,dc=com",
            &["example".to_string()],
            true,
            &[],
        )
        .expect("domain entry");
        assert_eq!(entry.dn, "sambaDomainName=EXAMPLE,dc=example,dc=com");
        assert!(
            samba_domain_entry(&app, "dc=example,dc=com", &["other".to_string()], true, &[])
                .is_none()
        );
    }
}
