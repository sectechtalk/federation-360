// New hire > Project setup (owner, 2026-12-05: every 360 app gets the same New hire section as Entity 360: Start here,
// Project setup, Feature requests). How Federation 360 runs on this PC, the update command, the optional containers and
// what reading a tenant needs. Static page; the commands come from README.md (Use it) and docker-compose.yml.
import { CodeBlock } from "../components/ui";
import { Section } from "../components/Section";
import { WORKDIR } from "../data/workdir";

export const SETUP_UPDATE = `cd ${WORKDIR}; git restore package-lock.json; git pull; docker compose up --build -d`;

// [what, address, how to start it]
export const SETUP_CONTAINERS: [string, string, string][] = [
  ["The app, with hot reload", "http://localhost:5173", "docker compose up --build -d"],
  ["The production build", "http://localhost:8080", "docker compose --profile preview up --build -d preview"],
  ["Lab test app (Live test page)", "http://localhost:5174", "lab/testapp/Start-F360TestApp.ps1"],
  ["Identity lab Keycloak (second IdP)", "http://localhost:8081", "lab/idlab/Start-F360Keycloak.ps1"],
];

// [part, needs]
export const SETUP_NEEDS: [string, string][] = [
  ["Running it", "Docker Desktop and Git (or Node.js 22: npm ci, then npm run dev). Keep port 5173: Discover's browser sign-in uses http://localhost:5173 as its redirect URI."],
  ["Discover and the protect pages, signed in", "The client ID of your F360-Discovery app registration (single-page app, PKCE, read-only Graph permissions). The token stays in memory."],
  ["Sign-in logs through Graph", "Entra ID P1 or higher (risk levels need P2). Free tenants use the admin center's Download JSON instead."],
  ["The PowerShell exports", "PowerShell 7. Each page's Copy run command carries the whole script; nothing is saved as a .ps1 unless you download it."],
  ["Live refresh capture", "The Federation 360 Capture extension in Edge or Chrome (optional)."],
  ["Before a pull request", "npm test and npm run build."],
];

export default function ProjectSetup() {
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Project setup</h1>
          <p>How Federation 360 runs on this PC, the one command that updates and restarts it after a merge, and what each part needs.</p>
        </div>
      </div>

      <Section className="stack">
        <h2>Update and restart after a merge</h2>
        <p className="muted">PowerShell 7. The app runs in Docker and comes back on its own whenever Docker starts. If package.json changed, run docker compose down -v first.</p>
        <CodeBlock code={SETUP_UPDATE} />
      </Section>

      <Section className="stack">
        <h2>What runs where</h2>
        <div className="table-wrap">
          <table>
            <thead><tr><th scope="col">What</th><th scope="col">Address</th><th scope="col">Start it with</th></tr></thead>
            <tbody>
              {SETUP_CONTAINERS.map(([what, url, cmd]) => (
                <tr key={what}><th scope="row">{what}</th><td>{url}</td><td><code>{cmd}</code></td></tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="small muted">Watch the log with docker compose logs -f dev; stop it with docker compose down.</p>
      </Section>

      <Section className="stack">
        <h2>What each part needs</h2>
        <div className="table-wrap">
          <table>
            <thead><tr><th scope="col">Part</th><th scope="col">Needs</th></tr></thead>
            <tbody>
              {SETUP_NEEDS.map(([part, needs]) => (
                <tr key={part}><th scope="row">{part}</th><td>{needs}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="small muted">README.md has every step in full: Use it, Discover your tenant and the lab.</p>
      </Section>
    </div>
  );
}
