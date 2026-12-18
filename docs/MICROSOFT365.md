# Microsoft 365: setting up the tenant

Belvedere connects to Microsoft 365 through a single app registration in Microsoft Entra ID. This guide describes the one-time configuration that a tenant administrator performs, and what each step grants. Every step follows the principle of least privilege: the app registration holds only the permissions that the enabled features require. The Microsoft 365 page in Belvedere shows which application permissions are granted to the app registration, and flags any permission that is not required.

The steps are the same in every cloud. Commercial and GCC tenants use the Microsoft Entra admin center at `entra.microsoft.com`; GCC High tenants use `entra.microsoft.us`. The Microsoft 365 page in Belvedere lists the same steps beside its form, with a link to the admin center of the selected cloud.

Registering the application requires the Application Administrator or Cloud Application Administrator role. Granting admin consent for Microsoft Graph application permissions requires the Privileged Role Administrator role.

## Required permissions

| Permission | Type | Required for | Access granted |
| --- | --- | --- | --- |
| `openid`, `profile` | Microsoft Graph, delegated (OpenId permissions) | Sign in with Microsoft | Sign-in only: the user's identity, in the ID token. No access to any user's data. |
| `GroupMember.Read.All` | Microsoft Graph, application | Entra ID sign-in and synchronization | Group memberships. No access to group content. |
| `User.ReadBasic.All` | Microsoft Graph, application | Entra ID sign-in and synchronization | A user's display name, user principal name, and email address. Nothing else. |
| `Application Mail.Send` | Exchange Online, an application role scoped to one mailbox | Email through Microsoft 365 | Send as that one mailbox. No other mailbox, and no read access. |
| `TeamsActivity.Send.User` | Teams, a resource-specific permission of the Teams app, granted by installing the app for a user | Teams notifications | Send a notification to that user's activity feed. No read access, and no access to users the app is not installed for. |
| `Sites.Selected` | Microsoft Graph, application, with a write grant on one SharePoint site | The SharePoint visitor log | No access by itself. With the grant: the lists of that one site. |

Never grant the following: `Directory.Read.All`, `User.Read.All`, `Group.Read.All`, `User.Read` or any other delegated permission, `offline_access`, the Microsoft Graph permission `Mail.Send` (allows sending as any mailbox in the tenant), the Microsoft Graph permission `TeamsActivity.Send` (allows notifications to any user in the tenant), `Sites.Read.All`, `Sites.ReadWrite.All`, `Sites.Manage.All` or `Sites.FullControl.All` (allow access to every SharePoint site in the tenant), or a client secret.

## 1. Register the application

1. In the Microsoft Entra admin center, go to **Entra ID** > **App registrations** and select **New registration**.
2. **Name**: enter a name, for example `Belvedere`.
3. **Supported account types**: select **Single tenant only**.
4. Leave **Redirect URI** empty for now, and select **Register**.
5. On the app registration's **Overview** page, copy the **Directory (tenant) ID** and the **Application (client) ID**.

## 2. Configure Belvedere

1. Sign in to Belvedere as an Administrator and open the Microsoft 365 page.
2. Under App Registration, select the **Cloud**, enter the **Directory (tenant) ID** and the **Application (client) ID**, and select **Save**.
3. Under Certificate, select **Generate certificate**, then **Download certificate**. The file contains only the certificate. The private key is generated on the server and never leaves it.

## 3. Upload the certificate

1. In the app registration, go to **Certificates & secrets** > **Certificates** and select **Upload certificate**.
2. Select the downloaded file, and select **Add**.
3. Do not add a client secret. If the app registration has one, delete it.

## 4. Add the redirect URI

1. The Microsoft 365 page in Belvedere shows the redirect URI: the public address of the installation followed by `/admin/callback`. The public address is configured on the Settings page.
2. In the app registration, go to **Authentication**. The admin center shows this page in one of two layouts:
   - With a **Redirect URI configuration** tab: select **Add Redirect URI**, then **Web**.
   - With a **Platform configurations** heading: select **Add a platform**, then **Web**.
3. Enter the redirect URI exactly as Belvedere shows it, and select **Configure**.
4. Leave both check boxes under **Implicit grant and hybrid flows** cleared.

Without this step, Microsoft refuses every sign-in with `AADSTS500113: No reply address is registered for the application`. Reply address and reply URL are Microsoft's other names for the redirect URI.

## 5. Add the API permissions

1. In the app registration, go to **API permissions**.
2. Select **Add a permission** > **Microsoft Graph** > **Application permissions**, select `GroupMember.Read.All` and `User.ReadBasic.All`, and select **Add permissions**.
3. Select **Add a permission** > **Microsoft Graph** > **Delegated permissions**, select `openid` and `profile` under **OpenId permissions**, and select **Add permissions**. Sign-in requires no other delegated permissions.
4. Select **Grant admin consent for** the tenant, and confirm with **Yes**. Users are then not prompted for consent at sign-in.
5. Remove `User.Read`, the delegated permission that a new app registration includes by default: select the three dots at the end of its row, and **Remove permission**. Sign-in does not use it.

## 6. Add optional claims

In the app registration, go to **Token configuration**, select **Add optional claim**, select the token type **ID**, select the two claims, and select **Add**:

- `onprem_sid`: the security identifier of the Active Directory account from which an Entra ID account was synchronized. With this claim, a user who exists in both directories maps to one Belvedere account, even if the two directories use different names for that user.
- `upn`: the user principal name.

Neither claim requires a permission beyond those added in step 5. If the portal offers to enable the Microsoft Graph `profile` permission for these claims, that is the delegated `profile` permission from step 5.

## 7. Configure the groups

Belvedere assigns roles by group membership. Nested group members are included.

1. Select or create two security groups: one for Administrators and one for Hosts. A member of both groups is an Administrator.
2. Optionally, select a group for each site. The site's kiosk suggests the members of that group to a guest as the host. Membership of this group does not grant sign-in.
3. Copy each group's Object ID from its Overview page.
4. In Belvedere, open the Authentication page, select **Enable Sign in with Microsoft**, enter the object IDs in **Administrators group object ID**, **Hosts group object ID (optional)** and, for each site, the site's suggestion group object ID field, and select **Save**. The confirmation message shows the number of Administrators and Hosts found.

If Active Directory is also an authentication source, use groups that are synchronized from Active Directory, and enter the same two groups in both sections, so that a user has the same role regardless of the sign-in method.

## 8. Test the connection

On the Microsoft 365 page in Belvedere, select **Test connection**.

- "Successfully connected to Microsoft 365. The certificate was accepted.": the app registration, the tenant and the certificate match.
- Every permission of an enabled feature shows **Granted**. A permission that shows **Missing** was not added or not granted admin consent. A new grant can take several minutes to appear.
- A permission that shows **Required** is needed by an enabled feature and has not been verified: Microsoft has issued no access token since the service started or the app registration changed, or the token did not list the granted permissions. This is the status, for example, when the first connection test fails.
- A permission that shows **Remove** is granted and not used by Belvedere: remove it from the app registration. **Granted, not in use** is a permission of a feature that is disabled, and **Not in use** is a permission that is neither granted nor required.

Then sign out, and sign in with Microsoft. The connection test does not cover the redirect URI, which Microsoft checks only at a sign-in:

- `AADSTS500113: No reply address is registered for the application`: the app registration has no redirect URI. Complete step 4.
- `AADSTS50011`, a redirect URI that does not match those configured for the application: the app registration has another redirect URI than the one Belvedere shows, for example after the public address changed. Add the one shown, and remove the other.

## Email through Microsoft 365

Skip this section if email is disabled or is sent through an SMTP server. No licensed user is required: messages are sent from a shared mailbox.

The right to send is not a Microsoft Graph permission. It is an Exchange Online application role, assigned to the app registration for one mailbox in Exchange Online PowerShell. Nothing is added under API permissions.

1. In the Exchange admin center, create a shared mailbox, for example `visitors@example.com`. Add the users who read replies as members of the mailbox.
2. In the Microsoft Entra admin center, open Enterprise applications, find the app registration by name, and copy its Object ID. This is the object ID of the enterprise application, which differs from the one on the app registration's Overview page.
3. As an Exchange administrator, connect to Exchange Online PowerShell (`Connect-ExchangeOnline`; for GCC High, add `-ExchangeEnvironmentName O365USGovGCCHigh`) and run the following commands, replacing the example values with the application (client) ID, the object ID and the mailbox address:

```powershell
New-ServicePrincipal -AppId 00000000-0000-0000-0000-000000000000 -ObjectId 11111111-1111-1111-1111-111111111111 -DisplayName "Belvedere"
New-ManagementScope -Name "Belvedere mailbox" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'visitors@example.com'"
New-ManagementRoleAssignment -Name "Belvedere sends as its mailbox" -App 11111111-1111-1111-1111-111111111111 -Role "Application Mail.Send" -CustomResourceScope "Belvedere mailbox"
```

4. Verify the assignment. `InScope` is `True` for the mailbox and `False` for any other mailbox:

```powershell
Test-ServicePrincipalAuthorization -Identity 11111111-1111-1111-1111-111111111111 -Resource visitors@example.com
Test-ServicePrincipalAuthorization -Identity 11111111-1111-1111-1111-111111111111 -Resource someone.else@example.com
```

5. In Belvedere, open the Notifications page. Under Email, set **Delivery method** to **Microsoft 365 (Microsoft Graph)**, enter the mailbox address as the **From address**, and select **Save**. Then, under Test Email, enter your own address as the **Recipient** and select **Send test email**.

A new role assignment takes between 30 minutes and two hours to take effect, although the test in step 4 shows it immediately. Until then, the test email fails with a message that Microsoft Graph denied sending as the mailbox. The Microsoft 365 page does not list this role, because no access token contains it: the test email is the only check.

Open the test email in each email client the organization uses, on a computer and on a phone, in light and dark mode. A message includes the logo only if the logo for the light theme is a PNG or GIF file of at most 200 KB. Some email clients display images in a message only after they are allowed; until then, the organization name is shown in place of the logo.

## Notifications in Teams

Skip this section if Teams notifications are not required. A recipient receives a notification under Activity in Teams, with a banner, and also by email if email is enabled.

The right to send notifications is not a Microsoft Graph permission either. It belongs to a Teams app that Belvedere generates for its app registration. A Teams administrator grants it to a user by installing the app for that user. Nothing is added under API permissions, and no consent is granted in Entra ID.

1. On the Microsoft 365 page in Belvedere, under Teams App, select **Download Teams app**. The package names the app registration, so download it after step 2 of the setup, and again if the application (client) ID changes.
2. As a Teams administrator, open the Teams admin center (`admin.teams.microsoft.com`; for GCC High, `admin.teams.microsoft.us`). Go to **Teams apps** > **Manage apps**, select **Actions** > **Upload new app**, and upload the package as a custom app for the organization. The app is named Belvedere. Custom apps must be allowed for the organization in the org-wide app settings on the same page.
3. Go to **Teams apps** > **Setup policies** and select a policy assigned to the intended recipients: the global policy for all users, or a dedicated policy for a group of users. Under **Installed apps**, select **Add apps**, add Belvedere, and select **Save**. Only users with this policy can receive Teams notifications.
4. Wait for the policy to apply. A setup policy can take several hours to reach a user, and up to a day in a large tenant.
5. In Belvedere, open the Notifications page, select **Enable Teams notifications**, and select **Save**. Then, signed in with Microsoft as yourself, select **Send test notification** under Test Teams Notification.

Test results:

- "Successfully sent a test notification. Check Activity in Teams.": check Activity in Teams, on a computer and on a phone.
- "Failed to send the test notification: the Teams app is not installed for this account. An app setup policy can take several hours to apply.": the app is not yet installed for your account. Confirm that the policy from step 3 is assigned to you, and wait.
- "Failed to send the test notification: this account was not found in Teams.": the account you signed in with is not a Teams user in this tenant.
- "Failed to send the test notification: Microsoft Graph returned", followed by an error code: the app was not uploaded for this app registration, or the tenant does not allow apps to receive permissions from the users they are installed for. This is controlled by the Teams setting for resource-specific consent of apps, which must be enabled for personal apps.

The Notifications page shows the number of users for whom Teams rejected a notification in the last 7 days. These are users from step 3 whom the policy has not yet reached, or who are not assigned the policy. They are still notified by email if email is enabled.

A phone displays a notification only if the tenant's Teams settings allow notifications from the organization's custom apps. Run the test on a phone before relying on it.

## The visitor log in SharePoint

Skip this section if visits are not to be written to SharePoint. When the SharePoint visitor log is enabled, every visit has one item in a list: the guest, the company, the host, the times, and how the visit ended. SharePoint retains the items according to the tenant's retention policies, including after Belvedere has purged a visit's details, so the tenant controls how long guest records are kept and who can read them.

The app registration receives the `Sites.Selected` permission, which grants no access to any site by itself, and a write grant on one site. Create a site dedicated to the visitor log: the grant applies to the whole site, and every member of the site can read the guests' names and email addresses.

1. In the app registration, go to **API permissions**, select **Add a permission** > **Microsoft Graph** > **Application permissions**, select `Sites.Selected`, select **Add permissions**, and grant admin consent.
2. In SharePoint, create a site for the visitor log, for example `https://example.sharepoint.com/sites/frontdesk`, and add as members the users who need to read the list.
3. As a SharePoint administrator, connect with Microsoft Graph PowerShell and create the list. The scope applies to your own session only and is not granted to the app registration. For GCC High, add `-Environment USGov` to the first line.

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

4. Index the Title column. An item's title is the visit ID, which is used to look up the item for a visit:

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

6. In Belvedere, open the Auditing page. Under SharePoint Visitor Log, select **Enable SharePoint visitor log**, enter the **Site URL** as shown in the browser and the **List name**, and select **Save**. Saving verifies the list. If verification fails, the error names the missing columns by the internal names in the script above, or reports that the site or list was not found, or that access was denied to the app registration, which indicates a problem with step 1 or step 5.
7. Check in a guest. The item appears in the list within one minute, and a check-out updates it within another minute. Then open the Microsoft 365 page and select **Test connection**: `Sites.Selected` shows Granted.

Notes:

- Column headings, list views and read permissions belong to SharePoint and can be changed there. The internal column names in the script above are the names Belvedere writes to, and must not change.
- Belvedere rewrites an item's state, end time and details-purged flag whenever the visit changes; manual changes to these three columns are overwritten. The other columns are written once.
- Belvedere never deletes items from the list. A retention policy or retention label of the tenant determines how long an item is kept.
- Visits from before the visitor log was enabled are not written. The CSV export on the Visits page includes them. Its column headings are not the list's internal column names, and importing the file into the list has not been tested.
- While SharePoint rejects visits, a banner on every Administrator's page reports the failure, the Auditing page shows since when no visit was written and the last error returned by Microsoft, and visits remain pending in order. **Verify list** on the same page checks the list again, for example after a column was added or the list was recreated under the same name.

## One person, one account

A user who exists in both Active Directory and Entra ID maps to one Belvedere account when the two directories identify the user consistently. Belvedere uses the best of three values that the two accounts have in common:

1. The security identifier. Add the `onprem_sid` claim from step 6. It links the two accounts precisely at the user's first sign-in through Entra ID, even if every name differs. Only an Entra ID account that is synchronized from Active Directory has it.
2. The user principal name. The same name in both directories links the two accounts before the user's first sign-in.
3. The email address. The two accounts are linked if the email address of one is the email address or the user principal name of the other. This links accounts that are kept separately in each directory, such as an administrative account: for example `pat_admin@corp.example.com` in Active Directory, with the email address `pat_admin@example.com`, and `pat_admin@example.com` in Entra ID.

A name or an address links two accounts only if exactly one account has it in each directory, and never if the two accounts have different security identifiers. Give each account its own address: an administrative account whose email address is the mailbox of the user's everyday account is not linked by that address. A display name does not link accounts.

Each directory still assigns the role for its own sign-ins. Add the user's accounts to the corresponding groups in both directories, so that the role is the same regardless of the sign-in method.

To separate two accounts that were linked by a name, select **Unlink** on the Users page. The Entra ID account is then listed as a separate user with no sites assigned, and its sessions end. The Active Directory account keeps the sites and two-factor authentication. Belvedere does not link an unlinked account by a name again. To link it again, select **Relink** on its row. Unlink is not available for accounts that a security identifier links.

Belvedere unlinks two accounts itself if a name linked them and the security identifiers show that they are different accounts: for example, if the first sign-in through Entra ID returns an `onprem_sid` claim that is not the security identifier of the linked Active Directory account. The log reports it, and so does the result of a sync that is started on a page.

## Renewing the certificate

The certificate is valid for two years. Belvedere raises an alert 30 days before it expires.

1. On the Microsoft 365 page, select **Generate new certificate**, then download the certificate.
2. Upload it to the app registration alongside the active certificate.
3. Select **Test connection**. The new certificate becomes active after the first successful authentication with it; until then, the active certificate remains in use.
4. Delete the previous certificate from the app registration.

## After a rebuild

A backup does not contain the app registration settings or the private key. On a rebuilt installation, select the cloud and enter the two IDs again, generate a certificate, upload it, and delete the previous certificate from the app registration.

Then configure again what used the app registration, because a backup does not contain these settings either:

- On the Authentication page: **Enable Sign in with Microsoft** and the group object IDs from step 7.
- On the Notifications page: the delivery method and the From address, and **Enable Teams notifications**.
- On the Auditing page: the SharePoint visitor log.

Nothing changes in the tenant: the groups, the role assignment for the mailbox, the Teams app, and the list with its grant remain as they were. "Rebuild a kiosk" in [deploy/README.md](../deploy/README.md) lists everything else that a backup does not contain.
