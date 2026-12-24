---
id: sentinel-standard
vendor: Microsoft
dialect: kql
version: 2026-12-24
license: MIT
hostnames: portal.azure.com, security.microsoft.com
path-hint: (sentinel|SecurityInsights)
---

# Microsoft Sentinel — hunting playbook

Identity and cloud focused hunts over a Sentinel workspace: Entra ID sign-ins,
audit events, Office activity and Azure resource changes.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `range` | Time range | `24h` | `1h`, `24h`, `7d`, `30d` |  |

## Identity › Brute force and spray
<!-- group: identity/bruteforce -->

### Failed sign-ins grouped by source IP
<!-- id: failed-signins-by-ip -->

Starting point for any password attack triage. Many accounts from one address
suggest a spray; one account with many failures is usually a stale password.

- ATT&CK: T1110

```kql
SigninLogs
| where TimeGenerated > ago(<range|raw>)
| where ResultType !in ("0", "50125", "50140", "70043", "70044")
| summarize Failures = count(), Accounts = dcount(UserPrincipalName),
            Targets = make_set(UserPrincipalName, 25),
            Reasons = make_set(ResultDescription, 5),
            FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
          by IPAddress, Location
| where Failures > 10
| sort by Accounts desc, Failures desc
```

### Password spray — many accounts, few attempts each
<!-- id: password-spray -->

Spraying looks different from brute force: a wide account fan-out with a low
number of attempts per account. The result codes are wrong password, locked,
expired and missing password.

- ATT&CK: T1110.003

```kql
SigninLogs
| where TimeGenerated > ago(<range|raw>)
| where ResultType in ("50126", "50053", "50055", "50056")
| summarize Attempts = count(), Accounts = dcount(UserPrincipalName), Apps = make_set(AppDisplayName, 5)
          by IPAddress, Location, bin(TimeGenerated, 1h)
| extend AttemptsPerAccount = round(1.0 * Attempts / Accounts, 1)
| where Accounts >= 10 and AttemptsPerAccount <= 5
| sort by Accounts desc
```

### Successful sign-in from a spraying source
<!-- id: spray-success -->

Joins the failures with the successes that came later from the same address, so
you immediately see which account fell. Company egress addresses are the
expected false positive.

- ATT&CK: T1110.003, T1078.004

```kql
let Sprayers = SigninLogs
    | where TimeGenerated > ago(<range|raw>)
    | where ResultType in ("50126", "50053", "50055", "50056")
    | summarize Failures = count(), FailedAccounts = dcount(UserPrincipalName), FirstFailure = min(TimeGenerated) by IPAddress
    | where Failures >= 20 and FailedAccounts >= 5;
SigninLogs
| where TimeGenerated > ago(<range|raw>)
| where ResultType == "0"
| join kind=inner Sprayers on IPAddress
| where TimeGenerated > FirstFailure
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, Failures, FailedAccounts,
          AuthenticationRequirement, ConditionalAccessStatus, UserAgent
| sort by TimeGenerated desc
```

### Repeated MFA prompts denied or ignored
<!-- id: mfa-fatigue -->

The password is already known to somebody and the user is being worn down with
push notifications. A success at the end of the series means the account is
compromised.

- ATT&CK: T1621

```kql
SigninLogs
| where TimeGenerated > ago(<range|raw>)
| summarize Rejected = countif(ResultType == "500121"),
            LastRejected = maxif(TimeGenerated, ResultType == "500121"),
            LastSuccess = maxif(TimeGenerated, ResultType == "0"),
            IPs = make_set(IPAddress, 10), Locations = make_set(Location, 10)
          by UserPrincipalName
| where Rejected >= 5
| extend SuccessAfterwards = LastSuccess > LastRejected
| sort by SuccessAfterwards desc, Rejected desc
```

## Identity › Anomalies
<!-- group: identity/anomaly -->

### Accounts signing in from several countries
<!-- id: multi-country-signin -->

A cheap impossible travel check: same account, several countries in the window.
Mobile carriers and VPN exits are the usual explanation.

- ATT&CK: T1078.004

```kql
SigninLogs
| where TimeGenerated > ago(<range|raw>)
| where ResultType == "0" and isnotempty(Location)
| summarize Countries = dcount(Location), CountryList = make_set(Location, 10),
            IPs = make_set(IPAddress, 10), Apps = make_set(AppDisplayName, 10), Logons = count()
          by UserPrincipalName
| where Countries > 1
| sort by Countries desc
```

### Device code sign-ins
<!-- id: device-code-signin -->

Device code phishing makes the victim authorise the attacker's session on a
genuine Microsoft page. Outside of shared screens and command line tools almost
nobody needs this flow.

- ATT&CK: T1528, T1566.002
- Tags: phishing
- Reference: https://learn.microsoft.com/entra/identity/conditional-access/concept-authentication-flows

```kql
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(<range|raw>)
| where AuthenticationProtocol =~ "deviceCode"
| project TimeGenerated, UserPrincipalName, AppDisplayName, ResourceDisplayName, IPAddress, Location,
          ResultType, ResultDescription, UserAgent
| sort by TimeGenerated desc
```

### Successful sign-ins over legacy authentication
<!-- id: legacy-auth -->

Legacy protocols cannot perform MFA; a success here is worth a look and usually
ends with the protocol being blocked.

- ATT&CK: T1078.004
- Tags: hygiene

```kql
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(<range|raw>)
| where ResultType == "0"
| where isnotempty(ClientAppUsed) and ClientAppUsed !in ("Browser", "Mobile Apps and Desktop clients")
| summarize Logons = count(), IPs = make_set(IPAddress, 10), Protocols = make_set(ClientAppUsed, 5), LastSeen = max(TimeGenerated)
          by UserPrincipalName
| sort by Logons desc
```

## Identity › Privilege
<!-- group: identity/privilege -->

### Privileged roles assigned
<!-- id: privileged-role-assigned -->

Directory role changes, which is how an attacker makes access durable. Changes
made outside Privileged Identity Management deserve priority.

- ATT&CK: T1098.003

```kql
AuditLogs
| where TimeGenerated > ago(<range|raw>)
| where OperationName startswith "Add member to role" or OperationName startswith "Add eligible member to role"
| mv-apply Property = TargetResources[0].modifiedProperties on (
    summarize Role = take_anyif(tostring(Property.newValue), tostring(Property.displayName) == "Role.DisplayName")
  )
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
         Target = coalesce(tostring(TargetResources[0].userPrincipalName), tostring(TargetResources[0].displayName))
| project TimeGenerated, OperationName, Actor, Target, Role = trim('"', Role), LoggedByService, Result
| sort by TimeGenerated desc
```

### OAuth application consent granted
<!-- id: oauth-consent -->

Illicit consent grants survive a password reset, so they are worth reviewing
one by one. Mail and file permissions given to an unknown application come
first.

- ATT&CK: T1528, T1098.003

```kql
AuditLogs
| where TimeGenerated > ago(<range|raw>)
| where OperationName has_any ("Consent to application", "Add delegated permission grant", "Add app role assignment")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
         ActorIP = tostring(InitiatedBy.user.ipAddress),
         App = tostring(TargetResources[0].displayName),
         Permissions = tostring(TargetResources[0].modifiedProperties)
| project TimeGenerated, OperationName, Actor, ActorIP, App, Permissions, Result
| sort by TimeGenerated desc
```

### Credentials added to an application
<!-- id: app-credential-added -->

A new secret or certificate on an existing application gives an attacker its
permissions without touching a user account.

- ATT&CK: T1098.001

```kql
AuditLogs
| where TimeGenerated > ago(<range|raw>)
| where OperationName has_any ("Add service principal credentials", "Certificates and secrets management")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
         ActorIP = tostring(InitiatedBy.user.ipAddress),
         App = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, ActorIP, App, Result, Changes = TargetResources[0].modifiedProperties
| sort by TimeGenerated desc
```

### Security information registered or changed
<!-- id: mfa-method-changed -->

After taking over an account, attackers register their own authenticator. Match
each hit with a help desk request or with the first day of a new employee.

- ATT&CK: T1098.005, T1556.006

```kql
AuditLogs
| where TimeGenerated > ago(<range|raw>)
| where OperationName has_any ("User registered security info", "User deleted security info", "User changed default security info", "Admin registered security info", "Register device")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName),
         ActorIP = tostring(InitiatedBy.user.ipAddress),
         Target = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, OperationName, Actor, Target, ActorIP, ResultReason, Result
| sort by TimeGenerated desc
```

## Email and collaboration
<!-- group: email -->

### Inbox forwarding or redirect rules created
<!-- id: inbox-forwarding -->

The most reliable business email compromise signal: mail forwarded outside, or
hidden from its owner.

- ATT&CK: T1114.003, T1564.008
- Tags: bec

```kql
OfficeActivity
| where TimeGenerated > ago(<range|raw>)
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| where Parameters has_any ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", "ForwardingSmtpAddress", "DeleteMessage", "MoveToFolder")
| project TimeGenerated, UserId, Operation, ClientIP, Parameters
| sort by TimeGenerated desc
```

### Mailbox delegation granted
<!-- id: mailbox-permission-change -->

Full access or send-as granted to another account, a quiet way to keep reading
someone's mail.

- ATT&CK: T1098.002
- Tags: bec

```kql
OfficeActivity
| where TimeGenerated > ago(<range|raw>)
| where Operation in~ ("Add-MailboxPermission", "Add-RecipientPermission", "Add-MailboxFolderPermission", "AddFolderPermissions")
| where UserId !startswith "NT AUTHORITY"
| project TimeGenerated, UserId, Operation, ClientIP, OfficeObjectId, Parameters
| sort by TimeGenerated desc
```

### Mass file downloads from SharePoint and OneDrive
<!-- id: mass-download -->

Accounts that downloaded or synchronised an unusual number of files in one hour.
Compare with the person's role before calling it exfiltration.

- ATT&CK: T1530, T1213.002

```kql
OfficeActivity
| where TimeGenerated > ago(<range|raw>)
| where OfficeWorkload in~ ("SharePoint", "OneDrive")
| where Operation in~ ("FileDownloaded", "FileSyncDownloadedFull")
| summarize Files = dcount(OfficeObjectId), Sites = dcount(Site_Url), IPs = make_set(ClientIP, 10), Agents = make_set(UserAgent, 5)
          by UserId, bin(TimeGenerated, 1h)
| where Files > 200
| sort by Files desc
```

## Cloud resources
<!-- group: cloud -->

### Network security group rules changed
<!-- id: azure-nsg-change -->

Firewall openings in the cloud subscription, including who made them.

- ATT&CK: T1686.001

```kql
AzureActivity
| where TimeGenerated > ago(<range|raw>)
| where OperationNameValue has "NETWORKSECURITYGROUPS"
| where OperationNameValue endswith "/WRITE" or OperationNameValue endswith "/DELETE"
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup, _ResourceId, ActivityStatusValue
| sort by TimeGenerated desc
```

### Azure role assignments created
<!-- id: azure-role-assignment -->

Owner or Contributor granted on a subscription. Entra ID role changes are in a
different log: run both queries.

- ATT&CK: T1098.003

```kql
AzureActivity
| where TimeGenerated > ago(<range|raw>)
| where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
| project TimeGenerated, Caller, CallerIpAddress, ActivityStatusValue, ResourceGroup, _ResourceId, Properties
| sort by TimeGenerated desc
```

### Key Vault secrets read
<!-- id: azure-key-access -->

Secret retrieval by an unusual principal is a strong post-compromise signal.
Reads both the resource specific table and the older AzureDiagnostics one.

- ATT&CK: T1555.006

```kql
let UpnClaim = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn";
union isfuzzy=true
  (AZKVAuditLogs
   | where TimeGenerated > ago(<range|raw>)
   | extend Caller = coalesce(tostring(Identity.claim[UpnClaim]), tostring(Identity.claim.appid)), SecretId = Id, Vault = _ResourceId, SourceIP = CallerIpAddress),
  (AzureDiagnostics
   | where TimeGenerated > ago(<range|raw>)
   | where ResourceType == "VAULTS"
   | extend Caller = coalesce(column_ifexists("identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s", ""), column_ifexists("identity_claim_appid_g", "")),
            SecretId = column_ifexists("id_s", ""), Vault = _ResourceId, SourceIP = CallerIPAddress)
| where OperationName in ("SecretGet", "SecretList", "KeyGet", "CertificateGet")
| summarize Reads = count(), Secrets = dcount(SecretId), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
          by Caller, SourceIP, Vault
| sort by Secrets desc
```

## Hygiene
<!-- group: hygiene -->

### Log sources that stopped reporting
<!-- id: ingestion-gaps -->

A blind spot is not a hunt result, but it is the reason a hunt found nothing.
Looks at the last 7 days whatever the time range parameter says.

- Tags: hygiene

```kql
union withsource = TableName *
| where TimeGenerated > ago(7d)
| summarize LastEvent = max(TimeGenerated), Events = count() by TableName
| extend HoursSilent = datetime_diff("hour", now(), LastEvent)
| where HoursSilent > 6
| sort by HoursSilent desc
```
