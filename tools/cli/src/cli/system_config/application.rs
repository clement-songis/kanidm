use crate::{handle_client_error, oauth2::read_image, ApplicationOpt, KanidmClientParser, OpType};

use kanidm_proto::{
    constants::{ATTR_APPLICATION_URL, ATTR_SAMBA_DOMAIN_NAME, ATTR_SAMBA_DOMAIN_SID},
    scim_v1::client::{ScimEntryApplicationPost, ScimReference},
};

impl ApplicationOpt {
    pub async fn exec(&self, opt: KanidmClientParser) {
        match self {
            Self::List => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_application_list(None).await {
                    Ok(response) => opt.output_mode.print_struct(&response),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }

            Self::Create {
                name,
                displayname,
                linked_group,
            } => {
                let client = opt.to_client(OpType::Write).await;

                let linked_group = ScimReference::from(linked_group);

                let application = ScimEntryApplicationPost {
                    name: name.clone(),
                    displayname: displayname.clone(),
                    linked_group,
                };

                match client.idm_application_create(&application).await {
                    Ok(_) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }

            Self::Get { name } => {
                let client = opt.to_client(OpType::Read).await;

                match client.idm_application_get(name, None).await {
                    Ok(response) => opt.output_mode.print_struct(&response),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }

            Self::Delete { name } => {
                let client = opt.to_client(OpType::Write).await;

                match client.idm_application_delete(name).await {
                    Ok(_) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            Self::SetSamba { name, sid, domain } => {
                if !is_domain_sid(sid) {
                    opt.output_mode.print_message(
                        "Invalid SID: expected S-1-5-21- followed by three numbers, as shown by `net getlocalsid`",
                    );
                    return;
                }
                let domain = domain.clone().unwrap_or_else(|| name.to_uppercase());
                let client = opt.to_client(OpType::Write).await;

                let result = match client
                    .idm_service_account_set_attr(name, ATTR_SAMBA_DOMAIN_SID, &[sid.as_str()])
                    .await
                {
                    Ok(()) => {
                        client
                            .idm_service_account_set_attr(
                                name,
                                ATTR_SAMBA_DOMAIN_NAME,
                                &[domain.as_str()],
                            )
                            .await
                    }
                    Err(e) => Err(e),
                };
                match result {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            Self::ClearSamba { name } => {
                let client = opt.to_client(OpType::Write).await;

                let result = match client
                    .idm_service_account_purge_attr(name, ATTR_SAMBA_DOMAIN_SID)
                    .await
                {
                    Ok(()) => {
                        client
                            .idm_service_account_purge_attr(name, ATTR_SAMBA_DOMAIN_NAME)
                            .await
                    }
                    Err(e) => Err(e),
                };
                match result {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            Self::SetUrl { name, url } => {
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_service_account_set_attr(name, ATTR_APPLICATION_URL, &[url.as_str()])
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            Self::ClearUrl { name } => {
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_service_account_purge_attr(name, ATTR_APPLICATION_URL)
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            Self::SetImage {
                name,
                path,
                image_type,
            } => {
                let image = match read_image(path, image_type.clone(), opt.debug) {
                    Ok(image) => image,
                    Err(err) => {
                        eprintln!("{err:?}");
                        return;
                    }
                };
                let client = opt.to_client(OpType::Write).await;
                match client.idm_application_update_image(name, image).await {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            Self::RemoveImage { name } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_application_delete_image(name).await {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
        }
    }
}

/// Samba domain SIDs are S-1-5-21 followed by three 32-bit sub-authorities.
fn is_domain_sid(sid: &str) -> bool {
    sid.strip_prefix("S-1-5-21-").is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('-').collect();
        parts.len() == 3 && parts.iter().all(|part| part.parse::<u32>().is_ok())
    })
}

#[cfg(test)]
mod tests {
    use super::is_domain_sid;

    #[test]
    fn test_is_domain_sid() {
        assert!(is_domain_sid("S-1-5-21-1111111111-2222222222-3333333333"));
        assert!(!is_domain_sid("S-1-5-21-1-2"));
        assert!(!is_domain_sid("S-1-5-21-1-2-3-500"));
        assert!(!is_domain_sid("S-1-5-32-1-2-3"));
        assert!(!is_domain_sid("S-1-5-21-a-2-3"));
    }
}
