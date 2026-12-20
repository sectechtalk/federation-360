import type { ReactNode } from "react";

// 360 standard (2026-12-07, same pattern as ex360 #117): links to admin portals (Entra, Azure, Intune, Microsoft 365)
// sit at the BOTTOM of their section, after every other part of it (action buttons included), in their own sub-section
// titled "Portal links:". Never right under the section heading.
export function PortalLinks({ children }: { children: ReactNode }) {
  return (
    <div className="portal-links-block">
      <p className="portal-links-label">Portal links:</p>
      <div className="portal-links-row">{children}</div>
    </div>
  );
}
