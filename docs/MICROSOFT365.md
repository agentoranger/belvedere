# Microsoft 365: setting up the tenant

Belvedere connects to Microsoft 365 through one single-tenant app registration in Microsoft Entra ID. This guide is the one-time setup a tenant administrator performs, and what each step grants. The registration holds only the permissions that the enabled features require. The Microsoft 365 page in Belvedere lists the same steps beside its form, links to the admin center of the selected cloud, shows the application permissions granted to the registration, and flags any that is not required.

The steps are the same in every cloud. Commercial and GCC tenants use the Microsoft Entra admin center at `entra.microsoft.com`; GCC High tenants use `entra.microsoft.us`.

Registering the application requires the Application Administrator or Cloud Application Administrator role. Granting admin consent for Microsoft Graph application permissions requires the Privileged Role Administrator role.

## Required permissions

| Permission | Type | Required for | Access granted |
| --- | --- | --- | --- |
| `openid`, `profile` | Microsoft Graph, delegated (OpenId permissions) | Sign in with Microsoft | The user's identity in the ID token, for sign-in only. No access to any user's data. |
| `GroupMember.Read.All` | Microsoft Graph, application | Entra ID sign-in and synchronization | Group memberships, not group content. |
| `User.ReadBasic.All` | Microsoft Graph, application | Entra ID sign-in and synchronization | A user's display name, user principal name and email address, nothing else. |
| `Application Mail.Send` | Exchange Online, an application role scoped to one mailbox | Email through Microsoft 365 | Send as that one mailbox. No other mailbox, no read access. |
| `TeamsActivity.Send.User` | Teams, a resource-specific permission of the Teams app, granted by installing the app for a user | Teams notifications | Send a notification to that user's activity feed. No read access, and no access to users without the app. |
| `Sites.Selected` | Microsoft Graph, application, with a write grant on one SharePoint site | The SharePoint visitor log | Nothing by itself. With the grant: the lists of that one site. |

Never grant: `Directory.Read.All`, `User.Read.All`, `Group.Read.All`, `User.Read` or any other delegated permission, `offline_access`, the Microsoft Graph permission `Mail.Send` (sends as any mailbox in the tenant), the Microsoft Graph permission `TeamsActivity.Send` (notifies any user in the tenant), `Sites.Read.All`, `Sites.ReadWrite.All`, `Sites.Manage.All` or `Sites.FullControl.All` (every SharePoint site in the tenant), or a client secret.

## 1. Register the application

1. In the Microsoft Entra admin center, go to **Entra ID** > **App registrations** and select **New registration**.
2. **Name**: for example `Belvedere`.
3. **Supported account types**: **Single tenant only**.
4. Leave **Redirect URI** empty, and select **Register**.
5. On the registration's **Overview** page, copy the **Directory (tenant) ID** and the **Application (client) ID**.

## 2. Configure Belvedere

1. Sign in to Belvedere as an Administrator and open the Microsoft 365 page.
2. Under App Registration, select the **Cloud**, enter the **Directory (tenant) ID** and the **Application (client) ID**, and select **Save**.
3. Under Certificate, select **Generate certificate**, then **Download certificate**. The file holds only the certificate: the private key is generated on the server and never leaves it.

## 3. Upload the certificate

1. In the app registration, go to **Certificates & secrets** > **Certificates** and select **Upload certificate**.
2. Select the downloaded file, and select **Add**.
3. Add no client secret, and delete any the registration has.

## 4. Add the redirect URI

1. The Microsoft 365 page in Belvedere shows the redirect URI: the public address of the installation (set on the Settings page) followed by `/admin/callback`. While the Web Server page separates the administration and kiosk hostnames, the public address is one of the Administration hostnames.
2. In the app registration, go to **Authentication**. The page has one of two layouts:
   - With a **Redirect URI configuration** tab: select **Add Redirect URI**, then **Web**.
   - With a **Platform configurations** heading: select **Add a platform**, then **Web**.
3. Enter the redirect URI exactly as Belvedere shows it, and select **Configure**.
4. Leave both check boxes under **Implicit grant and hybrid flows** cleared.

Without this step every sign-in fails with `AADSTS500113` (step 8).

## 5. Add the API permissions

1. In the app registration, go to **API permissions**.
2. Select **Add a permission** > **Microsoft Graph** > **Application permissions**, select `GroupMember.Read.All` and `User.ReadBasic.All`, and select **Add permissions**.
3. Select **Add a permission** > **Microsoft Graph** > **Delegated permissions**, select `openid` and `profile` under **OpenId permissions**, and select **Add permissions**. Sign-in needs no other delegated permission.
4. Select **Grant admin consent for** the tenant, and confirm with **Yes**, so that users are not prompted for consent at sign-in.
5. Remove `User.Read`, which a new registration includes by default and sign-in does not use: select the three dots at the end of its row, then **Remove permission**.

## 6. Add optional claims

In the app registration, go to **Token configuration**, select **Add optional claim**, select the token type **ID**, select the two claims, and select **Add**:

- `onprem_sid`: the security identifier of the Active Directory account that an Entra ID account was synchronized from. It maps a user who exists in both directories to one Belvedere account, even where the two directories name the user differently.
- `upn`: the user principal name.

Neither claim needs a further permission. If the portal offers to enable the Microsoft Graph `profile` permission for these claims, that is the delegated `profile` permission from step 5.

## 7. Configure the groups

Belvedere assigns roles by group membership, nested members included.

1. Select or create two security groups: one for Administrators and one for Hosts. A member of both is an Administrator.
2. Optionally, select a group for each site: the site's kiosk suggests its members to a guest as the host. This membership does not grant sign-in.
3. Copy each group's Object ID from its Overview page.
4. In Belvedere, open the Authentication page, select **Enable Sign in with Microsoft**, enter the object IDs in **Administrators group object ID**, **Hosts group object ID (optional)** and each site's suggestion group object ID field, and select **Save**. The confirmation shows the number of Administrators and Hosts found.

If Active Directory is also a sign-in source, use groups synchronized from Active Directory and enter the same two groups in both sections, so that a user's role does not depend on the sign-in method.

## 8. Test the connection

On the Microsoft 365 page in Belvedere, select **Test connection**. "Successfully connected to Microsoft 365. The certificate was accepted." means the app registration, the tenant and the certificate match. Every permission of an enabled feature should then show **Granted**:

| Status | Meaning |
| --- | --- |
| **Granted** | Required by an enabled feature, and granted. |
| **Missing** | Required, but not added or not granted admin consent. A new grant can take several minutes to appear. |
| **Required** | Required, and not yet verified: Microsoft has issued no access token since the service started or the registration changed, or the token did not list the granted permissions (for example, when the first connection test fails). |
| **Remove** | Granted and not used by Belvedere: remove it from the app registration. |
| **Granted, not in use** | Granted, for a feature that is disabled. |
| **Not in use** | Neither granted nor required. |

Then sign out and sign in with Microsoft: Microsoft checks the redirect URI only at a sign-in, so the connection test does not cover it. Reply address and reply URL are Microsoft's names for the redirect URI.

- `AADSTS500113: No reply address is registered for the application`: the registration has no redirect URI. Complete step 4.
- `AADSTS50011`, a redirect URI that does not match those configured for the application: the registration has a different redirect URI from the one Belvedere shows, for example after the public address changed. Add the one shown, and remove the other.

## Email through Microsoft 365

Skip this section if email is disabled or sent through an SMTP server. Messages are sent from a shared mailbox, so no licensed user is required.

The right to send is not a Microsoft Graph permission but an Exchange Online application role, assigned to the app registration for one mailbox in Exchange Online PowerShell. Nothing is added under API permissions.

1. In the Exchange admin center, create a shared mailbox, for example `visitors@example.com`, and add the users who read replies as its members.
2. In the Microsoft Entra admin center, open Enterprise applications, find the app registration by name, and copy its Object ID. This is the enterprise application's object ID, not the one on the app registration's Overview page.
3. As an Exchange administrator, connect to Exchange Online PowerShell (`Connect-ExchangeOnline`; for GCC High, add `-ExchangeEnvironmentName O365USGovGCCHigh`) and run the following, replacing the example values with the application (client) ID, the object ID and the mailbox address:

```powershell
New-ServicePrincipal -AppId 00000000-0000-0000-0000-000000000000 -ObjectId 11111111-1111-1111-1111-111111111111 -DisplayName "Belvedere"
New-ManagementScope -Name "Belvedere mailbox" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'visitors@example.com'"
New-ManagementRoleAssignment -Name "Belvedere sends as its mailbox" -App 11111111-1111-1111-1111-111111111111 -Role "Application Mail.Send" -CustomResourceScope "Belvedere mailbox"
```

4. Verify the assignment: `InScope` is `True` for the mailbox and `False` for any other:

```powershell
Test-ServicePrincipalAuthorization -Identity 11111111-1111-1111-1111-111111111111 -Resource visitors@example.com
Test-ServicePrincipalAuthorization -Identity 11111111-1111-1111-1111-111111111111 -Resource someone.else@example.com
```

5. In Belvedere, open the Notifications page. Under Email, set **Delivery method** to **Microsoft 365 (Microsoft Graph)**, enter the mailbox address as the **From address**, and select **Save**. Under Test Email, enter your own address as the **Recipient** and select **Send test email**.

A new role assignment takes 30 minutes to two hours to take effect, although step 4 shows it at once. Until then the test email fails with a message that Microsoft Graph denied sending as the mailbox. No access token contains this role, so the Microsoft 365 page does not list it: the test email is the only check.

Open the test email in each email client the organization uses, on a computer and a phone, in light and dark mode. A message includes the logo only if the light theme's logo is a PNG, JPEG, or GIF file of at most 200 KB. A client that blocks images until allowed shows the organization name in its place.

## Notifications in Teams

Skip this section if Teams notifications are not required. A recipient is notified under Activity in Teams, with a banner, and also by email if email is enabled.

The right to send is not a Microsoft Graph permission either: it belongs to a Teams app that Belvedere generates for its app registration, and a Teams administrator grants it to a user by installing the app for that user. Nothing is added under API permissions, and no consent is granted in Entra ID.

1. On the Microsoft 365 page in Belvedere, under Teams App, select **Download Teams app**. The package names the app registration: download it after step 2 of the setup, and again if the application (client) ID changes.
2. As a Teams administrator, open the Teams admin center (`admin.teams.microsoft.com`; for GCC High, `admin.teams.microsoft.us`). Go to **Teams apps** > **Manage apps**, select **Actions** > **Upload new app**, and upload the package as a custom app for the organization. The app is named Belvedere. The org-wide app settings on the same page must allow custom apps.
3. Go to **Teams apps** > **Setup policies** and select a policy assigned to the intended recipients: the global policy for all users, or a dedicated policy for a group. Under **Installed apps**, select **Add apps**, add Belvedere, and select **Save**. Only users with this policy can receive Teams notifications.
4. Wait for the policy to apply: several hours, and up to a day in a large tenant.
5. In Belvedere, open the Notifications page, select **Enable Teams notifications**, and select **Save**. Then, signed in with Microsoft as yourself, select **Send test notification** under Test Teams Notification.

Test results:

- "Successfully sent a test notification. Check Activity in Teams.": check Activity in Teams on a computer and on a phone.
- "Failed to send the test notification: the Teams app is not installed for this account. An app setup policy can take several hours to apply.": confirm that the policy from step 3 is assigned to you, and wait.
- "Failed to send the test notification: this account was not found in Teams.": your account is not a Teams user in this tenant.
- "Failed to send the test notification: Microsoft Graph returned", followed by an error code: the app was not uploaded for this app registration, or the tenant does not let apps receive permissions from the users they are installed for. The Teams setting for resource-specific consent of apps must be enabled for personal apps.

The Notifications page shows how many users Teams rejected a notification for in the last 7 days: users the step 3 policy has not yet reached or is not assigned to. They are still notified by email if email is enabled.

A phone shows a notification only if the tenant's Teams settings allow notifications from the organization's custom apps. Run the test on a phone before relying on it.

## The visitor log in SharePoint

Skip this section if visits are not written to SharePoint. With the visitor log enabled, every visit has one item in a list: the guest, the company, the host, the times, and how the visit ended. SharePoint keeps the items under the tenant's retention policies, also after Belvedere has purged a visit's details, so the tenant controls how long guest records are kept and who reads them.

The app registration receives `Sites.Selected`, which grants no access by itself, and a write grant on one site. Dedicate a site to the visitor log: the grant covers the whole site, and every member of the site can read the guests' names and email addresses.

1. In the app registration, go to **API permissions**, select **Add a permission** > **Microsoft Graph** > **Application permissions**, select `Sites.Selected`, select **Add permissions**, and grant admin consent.
2. In SharePoint, create a site for the visitor log, for example `https://example.sharepoint.com/sites/frontdesk`, and add the users who need to read the list as members.
3. As a SharePoint administrator, connect with Microsoft Graph PowerShell and create the list. The scope applies to your own session only, not to the app registration. For GCC High, add `-Environment USGov` to the first line.

```powershell
Connect-MgGraph -Scopes "Sites.FullControl.All"
$site = Get-MgSite -SiteId "example.sharepoint.com:/sites/frontdesk"
$text = @{ text = @{} }
$list = New-MgSiteList -SiteId $site.Id -BodyParameter @{
  displayName = "Visitor Log"
  list = @{ template = "genericList" }
  columns = @(
    @{ name = "VisitSite"; displayName = "Site" } + $text
    @{ name = "CheckedIn"; displayName = "Checked in"; dateTime = @{ format = "dateTime" } }
    @{ name = "VisitorName"; displayName = "Name" } + $text
    @{ name = "VisitorCompany"; displayName = "Company" } + $text
    @{ name = "VisitorEmail"; displayName = "Email" } + $text
    @{ name = "VisitHost"; displayName = "Host" } + $text
    @{ name = "VisitPurpose"; displayName = "Purpose" } + $text
    @{ name = "USPerson"; displayName = "US person"; boolean = @{} }
    @{ name = "NDAVersion"; displayName = "NDA version"; number = @{ decimalPlaces = "none" } }
    @{ name = "VisitState"; displayName = "State" } + $text
    @{ name = "VisitEnded"; displayName = "Ended"; dateTime = @{ format = "dateTime" } }
    @{ name = "KioskID"; displayName = "Kiosk"; number = @{ decimalPlaces = "none" } }
    @{ name = "DetailsPurged"; displayName = "Details purged"; boolean = @{} }
  )
}
```

4. Index the Title column. An item's title is the visit ID, by which Belvedere finds a visit's item:

```powershell
$title = Get-MgSiteListColumn -SiteId $site.Id -ListId $list.Id | Where-Object Name -eq "Title"
Update-MgSiteListColumn -SiteId $site.Id -ListId $list.Id -ColumnDefinitionId $title.Id -BodyParameter @{ indexed = $true }
```

5. Grant the app registration write access to this one site, replacing the example value with the application (client) ID, and list the site's permissions to verify the grant:

```powershell
New-MgSitePermission -SiteId $site.Id -BodyParameter @{
  roles = @("write")
  grantedToIdentities = @(@{ application = @{ id = "00000000-0000-0000-0000-000000000000"; displayName = "Belvedere" } })
}
Get-MgSitePermission -SiteId $site.Id | Format-List Id, Roles
Disconnect-MgGraph
```

6. In Belvedere, open the Auditing page. Under SharePoint Visitor Log, select **Enable SharePoint visitor log**, enter the **Site URL** as the browser shows it and the **List name**, and select **Save**. Saving verifies the list. A failure names the missing columns by their internal names in the script above, or reports that the site or list was not found, or that the app registration was denied access (a problem with step 1 or step 5).
7. Check in a guest. The item appears within one minute, and a check-out updates it within another minute. Then select **Test connection** on the Microsoft 365 page: `Sites.Selected` shows Granted.

Notes:

- Column headings, list views and read permissions belong to SharePoint and can be changed there. The internal column names in the script above are the names Belvedere writes to, and must not change.
- Belvedere rewrites an item's state, end time and details-purged flag whenever the visit changes, overwriting manual changes to these three columns. Only a close by staff, the midnight close and the purge of a guest's details leave the state and end time of an item whose state is neither On site nor empty, so an end time entered by hand is kept only if the state is changed with it. Belvedere writes the other columns once.
- After a restore or reset, the item of a guest who was on site and is not in the new record remains On site. Correct it in SharePoint.
- Belvedere never deletes items. A retention policy or retention label of the tenant decides how long an item is kept.
- Visits from before the visitor log was enabled are not written. The CSV export on the Visits page includes them, but its column headings are not the list's internal column names, and importing it into the list is untested.
- While SharePoint rejects visits, a banner on every Administrator's page reports the failure, the Auditing page shows since when no visit was written and Microsoft's last error, and visits wait in order. **Verify list** on the Auditing page checks the list again, for example after a column was added or the list was recreated under the same name.

## One person, one account

A user who exists in both Active Directory and Entra ID maps to one Belvedere account when the directories identify the user consistently. Belvedere links the two accounts by the best of three values ([staff-access.md](design/staff-access.md)):

1. The security identifier, from the `onprem_sid` claim (step 6). It links the accounts at the user's first sign-in through Entra ID, even if every name differs. Only an Entra ID account synchronized from Active Directory has it.
2. The user principal name. The same name in both directories links the accounts before the first sign-in.
3. The email address: the email address of one account is the email address or user principal name of the other. This links accounts kept separately in each directory, such as an administrative account: for example `pat_admin@corp.example.com` in Active Directory, with the email address `pat_admin@example.com`, and `pat_admin@example.com` in Entra ID.

A name or address links two accounts only if exactly one account has it in each directory, and never if their security identifiers differ. Give each account its own address: an administrative account whose email address is the mailbox of the user's everyday account is not linked by it. A display name links nothing.

Each directory assigns the role for its own sign-ins: add the user's accounts to the matching groups in both.

If a name linked two accounts and the security identifiers then differ (for example, the first Entra ID sign-in returns an `onprem_sid` that is not the linked Active Directory account's), Belvedere separates them. The Entra ID account becomes a separate user with no sites, and its sessions end; the Active Directory account keeps the sites and two-factor authentication. The log reports it, as does the result of a sync started on a page.

No page separates two linked accounts. Before the first synchronization, check that no two people share a user principal name or email address across the two directories.

## Renewing the certificate

The certificate is valid for two years. Belvedere raises an alert 30 days before it expires.

1. On the Microsoft 365 page, select **Generate new certificate**, then download the certificate.
2. Upload it to the app registration beside the active certificate.
3. Select **Test connection**. The new certificate becomes active after its first successful authentication; until then the active certificate stays in use.
4. Once the page shows no pending certificate, delete the previous certificate from the app registration.

## After a rebuild

A backup contains neither the app registration settings nor the private key. On a rebuilt installation, select the cloud, enter the two IDs, generate a certificate, upload it, and delete the previous certificate from the app registration.

A backup does not contain the settings that use the registration either. Configure them again:

- Authentication page: **Enable Sign in with Microsoft** and the group object IDs from step 7.
- Notifications page: the delivery method, the From address, and **Enable Teams notifications**.
- Auditing page: the SharePoint visitor log.

Nothing changes in the tenant: the groups, the mailbox role assignment, the Teams app, and the list with its grant stay as they were. "Rebuild a kiosk" in [deploy/README.md](../deploy/README.md) lists everything else a backup does not contain.
