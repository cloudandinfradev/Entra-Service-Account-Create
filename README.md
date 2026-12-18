# EntraSync Connect Account Create

Creates the AD DS connector account for Microsoft Entra Connect Sync in one domain and grants the permissions it needs, without Enterprise Admin rights.

Run `New-EntraSyncConnectorAccount.ps1` once in **each** domain that Entra Connect Sync reads from. The account it creates is the one you enter on the Entra Connect server under **Use existing AD account** during a custom install or a settings import.

## What the script does

1. Checks the prerequisites and confirms which domain it will configure.
2. Asks for the account name (default `svc-EntraSync`) and confirms it. If the account already exists, it offers to reuse it and only reapply permissions, and warns if the account is in any groups or is protected (`adminCount=1`).
3. Asks where to create the account. Type part of an OU name to search, or a full DN.
4. Creates a standard user that can't be delegated or change its own password. Optionally the password never expires. It generates a random 24-character password unless you enter one.
5. Shows a menu of Entra Connect features and grants the matching permissions on **this domain only**.
6. Optionally locks down the account's own ACL with `Set-ADSyncRestrictedPermissions` (recommended by Microsoft).
7. Counts the permission entries granted, prints a summary and writes a log file next to the script. Passwords are never logged.

## Permissions menu

Basic read is always applied. It also covers **directory extension attribute sync**, which has no cmdlet of its own because sync only reads those attributes.

| Menu | Feature | How it's granted |
| --- | --- | --- |
| (always) | Basic read | `Set-ADSyncBasicReadPermissions` |
| 1 | ms-DS-ConsistencyGuid as source anchor | `Set-ADSyncMsDsConsistencyGuidPermissions` |
| 2 | Password hash sync | `dsacls` on the domain root: Replicating Directory Changes and Replicating Directory Changes All |
| 3 | Password writeback | `Set-ADSyncPasswordWritebackPermissions` |
| 4 | Group writeback (Microsoft 365 groups) | `Set-ADSyncUnifiedGroupWritebackPermissions` |
| 5 | Exchange hybrid | `Set-ADSyncExchangeHybridPermissions` |
| 6 | Exchange mail public folders | `Set-ADSyncExchangeMailPublicFolderPermissions` |

The ADSyncConfig cmdlets are run with `-ADobjectDN <domain root>`, which limits them to the current domain and leaves AdminSDHolder alone. Microsoft's `Set-ADSyncPasswordHashSyncPermissions` always targets every domain in the forest, so the script grants those two rights with `dsacls` instead.

## Prerequisites

- **Where:** a domain-joined machine in the domain you're configuring, such as a DC. The script stops if the computer's domain and your sign-in domain don't match.
- **Who:** an administrator of that domain. Enterprise Admin is not required.
- **Tools:** RSAT AD DS tools, for the ActiveDirectory module and `dsacls`. On a server, run `Install-WindowsFeature RSAT-AD-Tools`.
- **PowerShell:** Windows PowerShell 5.1.
- **ADSyncConfig.psm1:** Microsoft's module. It isn't included in this repo. Copy it from an Entra Connect server into the same folder as the script:
  `C:\Program Files\Microsoft Azure Active Directory Connect\AdSyncConfig\ADSyncConfig.psm1`

## Usage

Save both files in one folder, open **Windows PowerShell as administrator** in that folder, and run:

```powershell
Unblock-File .\New-EntraSyncConnectorAccount.ps1, .\ADSyncConfig.psm1

# Dry run: shows what would happen without changing anything
.\New-EntraSyncConnectorAccount.ps1 -WhatIf

# Interactive run
.\New-EntraSyncConnectorAccount.ps1

# Non-interactive account, OU and features
.\New-EntraSyncConnectorAccount.ps1 -AccountName svc-EntraSync `
    -TargetOU "OU=Service Accounts,DC=contoso,DC=com" `
    -Features ConsistencyGuid,PasswordHashSync,PasswordWriteback
```

Run it as a saved `.ps1` file. Pasting it into a console or using **Run Selection** (F8) in VS Code fails, because the `param()` block is only valid in a script file.

When asked for an administrator login for the restricted permissions step, enter it as `DOMAIN\username` or `username@domain.fqdn`, and don't use the connector account. If no domain is entered, the script adds the current domain.

## Expected warnings

On a machine without Entra Connect installed, such as a DC, Microsoft's module prints two warnings. Both are harmless:

- `You will need to perform a full import to include any objects that may have come in scope…`: a reminder for the Entra Connect server. The new sync server does a full import anyway.
- `Azure AD Connect path not found… HKLM\SYSTEM\CurrentControlSet\Services\ADSync\Parameters`: the module looks for a local Entra Connect install and carries on without it.

## Checking the result

- In the summary, every permission line shows `OK` and **Permission entries for the account on the domain root** is above 0.
- For the full list of permissions on the domain root:

  ```powershell
  Import-Module .\ADSyncConfig.psm1
  Show-ADSyncADObjectPermissions -ADobjectDN 'DC=contoso,DC=com'
  ```

## Handing over the account

Give the Entra Connect team the account as `DOMAIN\username` with its password, using an approved secure method. A generated password is shown once at the end of the run and is never written to the log. Clear the console afterwards.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `Unexpected attribute 'CmdletBinding'` | The script was pasted or run as a selection. Run the saved `.ps1` file. |
| `ADSyncConfig.psm1 not found` | Copy the module next to the script, or pass `-ModulePath`. |
| `The directory service was unable to allocate a relative identifier` | A domain controller problem with RID allocation, not the script. Run `dcdiag /s:<DC> /test:ridmanager /v` and fix the RID master or pool before rerunning. |
| Account created but permissions fail straight after | Replication delay. Rerun with the same name and choose to reuse the existing account. |
| Only need to reapply the restricted permissions | Rerun, reuse the existing account, choose no extra features, and answer Y to the restrict prompt. Or run `Set-ADSyncRestrictedPermissions -ADConnectorAccountDN '<DN>' -Credential (Get-Credential)` directly. |

## Reference

- [Microsoft Entra Connect: Configure AD DS Connector Account Permissions](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-configure-ad-ds-connector-account)
- [Microsoft Entra Connect: Accounts and permissions](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions)

## Licence

MIT. See [LICENSE](LICENSE).
