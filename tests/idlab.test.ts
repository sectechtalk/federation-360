// @vitest-environment node
// Identity lab (lab/idlab): the Keycloak realm, the Docker service, the start script and the Terraform
// reply URL must agree on the realm name, the identity provider alias and the port, or Entra rejects the sign-in.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

describe("identity lab Keycloak", () => {
  const realm = JSON.parse(read("lab/idlab/keycloak/f360-lab-realm.json"));
  const script = read("lab/idlab/Start-F360Keycloak.ps1");
  const compose = read("docker-compose.yml");
  const tfVars = read("lab/terraform/variables.tf");
  const tfMain = read("lab/terraform/main.tf");

  it("realm file is the f360-lab realm with a public PKCE client and no secrets", () => {
    expect(realm.realm).toBe("f360-lab");
    const client = realm.clients.find((c: { clientId: string }) => c.clientId === "f360-kc-app");
    expect(client.publicClient).toBe(true);
    expect(client.attributes["pkce.code.challenge.method"]).toBe("S256");
    expect(JSON.stringify(realm)).not.toMatch(/secret/i);
  });

  it("Terraform reply URL matches Keycloak's broker endpoint for the script's alias", () => {
    expect(script).toContain("$realm = 'f360-lab'");
    expect(script).toContain("$alias = 'entra-saml'");
    expect(tfVars).toContain("http://localhost:8081/realms/f360-lab/broker/entra-saml/endpoint");
  });

  it("SP entity ID in the script matches the Terraform identifier URI", () => {
    expect(script).toContain('"api://$TenantId/f360-keycloak-saml"');
    expect(tfMain).toContain('"api://${var.tenant_id}/f360-keycloak-saml"');
  });

  it("Docker service listens on localhost:8081 only and keeps the admin password out of git", () => {
    expect(compose).toContain('"127.0.0.1:8081:8081"');
    expect(compose).toContain("--http-port=8081");
    expect(compose).toContain("lab/idlab/.local/keycloak.env");
    expect(read(".gitignore")).toContain("lab/idlab/.local/");
  });
});
