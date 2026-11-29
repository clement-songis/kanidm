# Samba

Kanidm can act as a read-only `ldapsam` password backend for Samba file servers. Samba needs
the NT hash of each user's password to perform NTLM authentication. Kanidm never computes it
for a person's main password: users opt in per [application password](ldap.md), and only for
applications an administrator has declared as serving a Samba domain.

> [!WARNING]
>
> An NT hash is an unsalted MD4 hash and a password equivalent: anyone who can read it can
> authenticate as the user against NTLM services ("pass-the-hash"), and it is cheap to crack
> offline. Restrict `idm_samba_hash_readers` to the Samba servers themselves.

## Configure the application

Create an LDAP application whose linked group contains the people allowed to use the file
server, then attach the Samba domain SID and name to it. For a standalone server the domain
name is the server's NetBIOS name (`net getlocalsid` prints the SID to reuse).

```bash
kanidm system application create samba "File server" samba_users
kanidm system application set-samba samba --sid S-1-5-21-1111111111-2222222222-3333333333 --domain FILESRV
```

`kanidm system application clear-samba samba` stops exposing the hashes again.

Users must be POSIX accounts (`kanidm person posix set <name>`): Samba SIDs are derived from
the `gidnumber` with the algorithmic mapping `rid = gidnumber * 2 + 1000`.

## Users

On the **App passwords** page of their profile, members of the linked group can generate a
password for the application and tick the box acknowledging the NT hash risks. Only one
Samba compatible password is allowed per user and application, since Samba reads a single
`sambaNTPassword` value. The CLI equivalent is
`kanidm person applications create <name> <application uuid> <label> --store-nt-hash`.

## Samba reader account

```bash
kanidm service-account create smbreader "Samba reader" idm_admins
kanidm group add-members idm_samba_hash_readers smbreader
kanidm group add-members idm_unix_authentication_read smbreader
kanidm service-account api-token generate smbreader samba-ldap
```

Members of `idm_samba_hash_readers` see, for people holding a Samba compatible password, the
`sambaSamAccount` attributes (`sambaSID`, `sambaPrimaryGroupSID`, `sambaNTPassword`,
`sambaAcctFlags`, `sambaPwdLastSet`) and a `sambaDomain` entry. Other accounts never see them.

## smb.conf

```ini
[global]
    workgroup = EXAMPLE
    netbios name = FILESRV
    security = user
    passdb backend = ldapsam:ldaps://idm.example.com:636
    ldap suffix = app=samba,dc=idm,dc=example,dc=com
    ldap admin dn = dn=token
    ldap ssl = off
    ldap passwd sync = no
    ldapsam:editposix = no
    algorithmic rid base = 1000
```

Store the API token as the LDAP admin password with `smbpasswd -w <token>` (as root). The
`app=<name>` component of the suffix selects the application when several serve Samba
domains. The directory is read-only: Samba's update attempts are refused with
`unwillingToPerform`, which it tolerates.

Samba still maps each user to a local Unix account, so the file server must resolve Kanidm
users through [PAM and nsswitch](pam_and_nsswitch.md).
