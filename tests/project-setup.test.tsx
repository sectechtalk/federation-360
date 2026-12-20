// New hire > Project setup (owner, 2026-12-05): every 360 app has a New hire section with Start here, Project setup and
// Feature requests. Project setup gives the update command and port, and nothing on it may leak to the public export.
import { existsSync, readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import ProjectSetup, { SETUP_UPDATE } from "../src/views/ProjectSetup";

const app = readFileSync("src/App.tsx", "utf8");

describe("Project setup", () => {
  it("sits in New hire between Start here and Feature requests", () => {
    const ids = [...app.matchAll(/\{ id: "([a-z-]+)", label: "[^"]+", group: "New hire"/g)].map((m) => m[1]);
    expect(ids).toEqual(["start", "project-setup", "feedback"]);
  });

  it("renders the update command and the port", () => {
    const out = renderToStaticMarkup(<ProjectSetup />);
    expect(out).toContain("<h1>Project setup</h1>");
    expect(SETUP_UPDATE).toMatch(/git pull; docker compose up --build -d$/);
    expect(out).toContain("http://localhost:5173");
  });

  // The deny list (tools/export.json) stays private, so the public copy skips this check.
  it.skipIf(!existsSync("tools/export.json"))("holds nothing the public export forbids", () => {
    const src = readFileSync("src/views/ProjectSetup.tsx", "utf8").toLowerCase();
    for (const term of JSON.parse(readFileSync("tools/export.json", "utf8")).forbidden as string[]) expect(src).not.toContain(term.toLowerCase());
  });
});
