# Microsoft 365: setting up the tenant

Belvedere reaches Microsoft 365 through one app registration in Entra ID. This page is what an administrator of the tenant does once, and what each step grants. The rule for every step is the least privilege: the registration holds what the features that are on need, and nothing else. The Microsoft 365 page of the staff pages shows which application permissions the registration was granted, and lists any it holds beyond that.

The steps are the same in every cloud. Commercial and GCC tenants use the Entra admin center at `entra.microsoft.com`; GCC High uses `entra.microsoft.us`.

## What the registration holds

| Permission | Kind | Needed for | What it allows |
| --- | --- | --- | --- |
| `openid`, `profile` | Microsoft Graph, delegated (OpenId permissions) | Sign in with Microsoft | The sign-in itself: who the person is, in the ID token. No access to anybody's data. |
| `GroupMember.Read.All` | Microsoft Graph, application | Entra ID sign-in and sync | Who is in a group. No group's content. |
| `User.ReadBasic.All` | Microsoft Graph, application | Entra ID sign-in and sync | The name, the sign-in name and the address of a person. Nothing else of them. |
| `Application Mail.Send` | Exchange Online, a role with a scope of one mailbox | Email through Microsoft 365 | Sending as that one mailbox. No other mailbox, and reading none. |
| `TeamsActivity.Send.User` | Teams, a right of the Teams app, given by installing the app for a person | Notifications in Teams | A notification in the activity feed of that person. It reads nothing, and reaches nobody the app is not installed for. |
| `Sites.Selected` | Microsoft Graph, application, with a grant to write on one SharePoint site | The visitor log in SharePoint | By itself nothing. With the grant: the lists of that one site. |

It never needs, and should never be given: `Directory.Read.All`, `User.Read.All`, `Group.Read.All`, `User.Read` or any other delegated permission, `offline_access`, the Microsoft Graph permission `Mail.Send`, which allows sending as every mailbox of the tenant, the Microsoft Graph permission `TeamsActivity.Send`, which allows a notification to everyone of the tenant, `Sites.Read.All`, `Sites.ReadWrite.All`, `Sites.Manage.All` or `Sites.FullControl.All`, which reach every SharePoint site of the tenant, or a client secret.

## 1. Register the application

1. In the Entra admin center open App registrations, and choose New registration.
2. Name it, for example `Belvedere`.
3. Supported account types: accounts in this organizational directory only (single tenant).
4. Leave the redirect URI empty for now, and register.
5. From the registration's Overview copy the Directory (tenant) ID and the Application (client) ID.

## 2. Enter it in Belvedere

1. Sign in to Belvedere as an Administrator and open Microsoft 365.
2. Choose the cloud, paste the two IDs, and save.
3. Under Certificate choose Make certificate, then Download certificate. The file holds the certificate alone. Its private key was made on the installation and stays there.

## 3. Give the registration the certificate

1. In the registration open Certificates & secrets, the Certificates tab, and choose Upload certificate.
2. Upload the downloaded file.
3. Add no client secret. If the registration has one, delete it.

## 4. The redirect address

1. Belvedere's Microsoft 365 page shows the redirect URI, which is the installation's public address followed by `/admin/callback`. The public address is set on the Settings page.
2. In the registration open Authentication, add a platform of the kind Web, and enter that address.
3. Leave both boxes under Implicit grant and hybrid flows empty.

## 5. The permissions

1. In the registration open API permissions.
2. Remove `User.Read`, the delegated permission a new registration starts with. The sign-in does not use it.
3. Choose Add a permission, Microsoft Graph, Delegated permissions, and under OpenId permissions add `openid` and `profile`. They are all the sign-in asks for.
4. Choose Add a permission, Microsoft Graph, Application permissions, and add `GroupMember.Read.All` and `User.ReadBasic.All`.
5. Choose Grant admin consent for the tenant. With it, nobody is asked to consent when they sign in.

## 6. Optional claims

In the registration open Token configuration, choose Add optional claim, token type ID, and add:

- `onprem_sid`: the security identifier of the account in Active Directory that an Entra ID account was synchronized from. With it, a person who is in both directories is one account in Belvedere also where the two directories name them differently.
- `upn`: the user principal name.

Neither needs a permission beyond those of step 5. If the portal offers to turn on the Microsoft Graph `profile` permission for them, that is the delegated `profile` of step 5.

## 7. The groups

Belvedere gives a role by membership of a group, and members of groups inside it count.

1. Choose or make two security groups: one whose members are Administrators, one whose members are Hosts. Someone in both is an Administrator.
2. For each site, optionally a group whose people that site's tablet suggests to a guest as the person being visited. Being in it lets nobody sign in.
3. Copy each group's Object ID from its Overview.
4. In Belvedere open Sign-in, turn on Sign in with Microsoft, paste the object IDs, and save. The answer says how many Administrators and Hosts were found.

Where Active Directory is a sign-in source too, name groups that are synchronized from it, the same two in both cards, so that a person has the same role whichever way they sign in.

## 8. Check

On Belvedere's Microsoft 365 page choose Check the registration.

- Microsoft accepted the certificate: the registration, the tenant and the certificate agree.
- Each permission reads Granted. A permission that reads Missing was not added or not consented to. A new grant can take some minutes to show.
- A permission listed as more than Belvedere uses should be removed from the registration.

Then sign out, and sign in with Microsoft.

## Email through Microsoft 365

Skip this where email is off or leaves through an SMTP server. No licensed user is needed: the messages are from a shared mailbox.

The right to send is not a permission of Microsoft Graph. It is a role in Exchange Online, given to the registration for one mailbox, and it is given in Exchange Online PowerShell. Nothing is added under API permissions.

1. In the Exchange admin center make a shared mailbox, for example `visitors@example.com`. Whoever should read replies is made a member of it.
2. In the Entra admin center open Enterprise applications, find the registration by its name, and copy its Object ID. It is the object ID of the enterprise application, which is not the one on the registration's Overview.
3. As an Exchange administrator, connect to Exchange Online PowerShell (`Connect-ExchangeOnline`; for GCC High add `-ExchangeEnvironmentName O365USGovGCCHigh`) and run, with the application (client) ID, that object ID and the mailbox's address in place of the examples:

```powershell
New-ServicePrincipal -AppId 00000000-0000-0000-0000-000000000000 -ObjectId 11111111-1111-1111-1111-111111111111 -DisplayName "Belvedere"
New-ManagementScope -Name "Belvedere mailbox" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'visitors@example.com'"
New-ManagementRoleAssignment -Name "Belvedere sends as its mailbox" -App 11111111-1111-1111-1111-111111111111 -Role "Application Mail.Send" -CustomResourceScope "Belvedere mailbox"
```

4. See what was given. `InScope` reads `True` for the mailbox, and `False` for any other:

```powershell
Test-ServicePrincipalAuthorization -Identity 11111111-1111-1111-1111-111111111111 -Resource visitors@example.com
Test-ServicePrincipalAuthorization -Identity 11111111-1111-1111-1111-111111111111 -Resource someone.else@example.com
```

5. In Belvedere open Notifications, choose Microsoft 365, enter the mailbox's address as the From address, and save. Then send a test message to yourself.

A new grant takes between 30 minutes and two hours to apply, though the test of step 4 shows it at once. Until then the test message answers that Microsoft refused to send as the mailbox. The Microsoft 365 page does not list this role, since no token names it: the test message is the check.

Open the test message in each mail reader the organization uses, on a computer and on a phone, in light and in dark. A message carries the logo only where the logo of the light pages is a PNG or a GIF of at most 200 KB. Some readers show a picture inside a message only after it is allowed, and the organization's name stands in its place until then.

## Notifications in Teams

Skip this where nobody is to be told in Teams. A person is told by a notification under Activity in Teams, with a banner, and by email as well where email is on.

The right to notify is not a permission of Microsoft Graph either. It belongs to a Teams app that Belvedere makes for its registration, and a person gives it by having the app installed, which a Teams administrator does for them. Nothing is added under API permissions, and nothing is consented to in Entra ID.

1. On Belvedere's Microsoft 365 page choose Download the Teams app. The file names the registration, so it is downloaded after step 2 of the setup and again if the application ID ever changes.
2. As a Teams administrator, open the Teams admin center (`admin.teams.microsoft.com`; for GCC High `admin.teams.microsoft.us`), and under Teams apps, Manage apps, upload the file as a new app of the organization. The app is named Belvedere. Custom apps have to be allowed for the organization, in the org-wide app settings of the same page.
3. Under Teams apps, Setup policies, add Belvedere to the Installed apps of a policy that the people to be told have: the global policy for everyone, or a policy of their own for a group of them. Only they can be told in Teams.
4. Wait. A setup policy can take some hours to reach a person, and a day in a large tenant.
5. In Belvedere open Notifications, choose Tell people in Teams, and save. Then, signed in with Microsoft as yourself, choose Send a test notification to my Teams.

What the test answers:

- Sent: look under Activity in Teams, on a computer and on a phone.
- Teams refused the notification for you: the app is not installed for you yet. See that the policy of step 3 is yours, and wait.
- Teams does not know your account: the account you signed in with is not one of this tenant's Teams.
- Microsoft refused the notification, with another word: the app was not uploaded for this registration, or the tenant does not let an app take rights from the people it is installed for. Teams has a setting for that, the resource-specific consent of apps, which has to be on for personal apps.

The Notifications page counts the people Teams refused a notification for in the last week. They are the people of step 3 the policy has not reached, or does not hold. Each of them is told by email all the same, where email is on.

A phone shows a notification only where the tenant's Teams allows it for the organization's own apps. Try the test on a phone before relying on it.

## The visitor log in SharePoint

Skip this where the visits are not to be written to SharePoint. With it, every visit has an item in one list: who came, from where, for whom, when, and how the visit ended. SharePoint keeps the items by the tenant's own retention, also after the installation has purged a visit's details, so the list is where the tenant decides how long a guest is kept and who reads it.

The registration gets the permission `Sites.Selected`, which by itself reaches no site, and a grant to write on one site. Make a site for the visitor log alone: the grant is for the whole site, and whoever is a member of the site reads the guests' names and email addresses.

1. In the registration open API permissions, choose Add a permission, Microsoft Graph, Application permissions, add `Sites.Selected`, and grant admin consent.
2. In SharePoint make a site for the visitor log, for example `https://example.sharepoint.com/sites/frontdesk`, and give it the members who are to read the list.
3. As a SharePoint administrator, connect with Microsoft Graph PowerShell and make the list. The scope is your own for this session and is not given to the registration. For GCC High add `-Environment USGov` to the first line.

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
    @{ name = "VisitHost"; displayName = "Person visited" } + $text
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

4. Give the title its index. The title of an item is the visit's ID, and the item of a visit is found by it:

```powershell
$title = Get-MgSiteListColumn -SiteId $site.Id -ListId $list.Id | Where-Object Name -eq "Title"
Update-MgSiteListColumn -SiteId $site.Id -ListId $list.Id -ColumnDefinitionId $title.Id -BodyParameter @{ indexed = $true }
```

5. Give the registration its grant on this one site, with the application (client) ID in place of the example, and see what the site has given:

```powershell
New-MgSitePermission -SiteId $site.Id -BodyParameter @{
  roles = @("write")
  grantedToIdentities = @(@{ application = @{ id = "00000000-0000-0000-0000-000000000000"; displayName = "Belvedere" } })
}
Get-MgSitePermission -SiteId $site.Id | Format-List Id, Roles
Disconnect-MgGraph
```

6. In Belvedere open Auditing, choose Write every visit to a list in SharePoint, enter the site's address as a browser shows it and the list's name, and save. The save finds the list. It answers which column the list lacks, by the name of the lines above, or that the site or the list was not found, or that Microsoft refused the registration, which is step 1 or step 5.
7. Check a guest in. The item is in the list within a minute, and a check-out changes it within another. Then open the Microsoft 365 page and choose Check the registration: `Sites.Selected` reads Granted.

What to know afterwards:

- The headings of the columns, the views of the list and who may read it are SharePoint's and can be changed there. The names of the lines above are the ones the kiosk writes to, and stay.
- The kiosk writes an item's state, when it ended and whether its details were purged again whenever the visit changes. What a person changes in those three columns does not last. It writes the other columns once.
- Nothing is removed from the list by the kiosk. A retention policy or a retention label of the tenant decides how long an item stays.
- Visits from before the visitor log was turned on are not written. The export of the Visits page has them, as a file SharePoint can take into the same list.
- While SharePoint does not take a visit, a banner on every Administrator's page says so, the Auditing page says since when and with which answer of Microsoft's, and the visits wait in order. Check the list, on the same page, asks for the list again: after it was given a column, or was made anew under its name.

## One person, one account

A person who is in Active Directory and in Entra ID is one account in Belvedere when the two directories agree on who they are:

- Keep the user principal name the same in both directories. It is what ties the two before anyone has signed in.
- Add the `onprem_sid` claim of step 6. It ties them exactly at a person's first sign-in through Entra ID, also where the principal names differ.

A mail address and a display name tie nobody.

## Renewing the certificate

The certificate is good for two years, and Belvedere's banner says so 30 days before it ends.

1. On the Microsoft 365 page choose Make the next certificate, and download it.
2. Upload it to the registration beside the one in use.
3. Choose Check the registration. The new certificate takes over at the first check Microsoft accepts it at; until then the old one goes on working.
4. Delete the old certificate from the registration.

## After a rebuild

A backup does not hold the registration or its key. On a rebuilt installation enter the two IDs again, make a certificate, upload it, and delete the old one from the registration. Then turn the visitor log on again on the Auditing page: the list and its grant are the tenant's and are as they were.
