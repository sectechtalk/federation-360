# Identity lab

A permanent, no-cost identity test environment that spans users and applications. The full plan (every skill,
the exercise that proves it, where it runs and what evidence it leaves) is the "Identity test lab plan" document
in the project.

| Place | What runs there |
| --- | --- |
| Lab tenant (Entra ID Free) | Lab users, OIDC/OAuth/SAML apps (lab/terraform), SCIM (lab/scim), test app (lab/testapp), Keycloak SAML app |
| A tenant with Entra ID P2 (optional) | Conditional Access, PIM, access reviews, entitlement management: LAB- test objects only, report-only first |
| Your PC (Docker) | Test app (lab/testapp), Keycloak (lab/idlab) |
| Your on-premises Active Directory with AD CS (optional) | Kerberos, LDAP, certificate-based authentication, hybrid sync |

What already existed before the identity lab: the OIDC single-page app and playground, LAB-API with a scope and
an app role, LAB-Daemon (client credentials with a certificate), two SAML apps, SCIM provisioning, and the test
app that plays SAML SP, daemon and protected API. The identity lab builds on those instead of repeating them.

## Exercise 1: Keycloak as a second SAML service provider brokering Entra

Shows: SAML 2.0 SP-initiated sign-in, federation metadata, signing certificate trust, attribute mapping,
identity brokering, SSO across two apps.

Account: a lab user such as lab.user1@<lab tenant>.onmicrosoft.com (must be listed in the GitHub variable LAB_USER_UPNS so it gets assigned).

1. In your copy of this repository on GitHub, open **Actions** > **Lab tenant (Terraform)**.
2. Click **Run workflow**, set **What to do** to **apply**, click the green **Run workflow** button.
3. When the run is green, open it, and in the summary copy the value after
   "Keycloak (identity lab) app ID for lab/idlab/Start-F360Keycloak.ps1 -AppId:".
4. In PowerShell 7 on your PC:

   ```powershell
   cd <your clone of this repository>
   git pull
   ./lab/idlab/Start-F360Keycloak.ps1 -TenantId <lab tenant id> -AppId <value from step 3>
   ```

   Success: the script ends with "Keycloak is ready." and prints three URLs.
5. Open a private browser window and go to http://localhost:8081/realms/f360-lab/account
6. Click **Entra ID (f360lab)**. Sign in as that lab user.
7. The first time, Keycloak shows **Update Account Information** with the email filled in; click **Submit**.

Success: the Keycloak account page shows lab.user1's name and email. With the Federation 360 Capture extension
on, the Flow tracer page (http://localhost:5173/#flowtracer) shows the SAML request from Keycloak and Entra's signed
SAML response.

Evidence to keep: the Flow tracer capture (SAML request Issuer `api://<tenant>/f360-keycloak-saml`, signed
response, NameID), and Keycloak's admin console page **Identity providers > entra-saml**.

Stop it: `docker compose --profile keycloak stop keycloak`. Data (users, settings) stays in the keycloak_data volume.

If Keycloak keeps restarting with `AccessDeniedException: /opt/keycloak/data/h2/...`, the volume was created by an older version of this file. Run `docker compose --profile keycloak down`, then `docker volume rm f-360_keycloak_data`, then the start script again. It rebuilds the realm and the Entra connection.
