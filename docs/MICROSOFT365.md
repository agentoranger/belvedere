# Microsoft 365: setting up the tenant

Belvedere reaches Microsoft 365 through one app registration in Entra ID. This page is what an administrator of the tenant does once, and what each step grants. The rule for every step is the least privilege: the registration holds what the features that are on need, and nothing else. The Microsoft 365 page of the staff pages shows which application permissions the registration was granted, and lists any it holds beyond that.

The steps are the same in every cloud. Commercial and GCC tenants use the Entra admin center at `entra.microsoft.com`; GCC High uses `entra.microsoft.us`.

## What the registration holds

| Permission | Kind | Needed for | What it allows |
| --- | --- | --- | --- |
| `openid`, `profile` | Microsoft Graph, delegated (OpenId permissions) | Sign in with Microsoft | The sign-in itself: who the person is, in the ID token. No access to anybody's data. |
| `GroupMember.Read.All` | Microsoft Graph, application | Entra ID sign-in and sync | Who is in a group. No group's content. |
| `User.ReadBasic.All` | Microsoft Graph, application | Entra ID sign-in and sync | The name, the sign-in name and the address of a person. Nothing else of them. |

It never needs, and should never be given: `Directory.Read.All`, `User.Read.All`, `Group.Read.All`, `User.Read` or any other delegated permission, `offline_access`, or a client secret.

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

A backup does not hold the registration or its key. On a rebuilt installation enter the two IDs again, make a certificate, upload it, and delete the old one from the registration.
