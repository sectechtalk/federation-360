// New hire > Feature requests (owner, 2026-12-04: the Feature requests page in every 360 app). Federation 360
// runs in the browser with no server and no sign-in of its own, so it has no token for Remediation 360's API. This page
// opens Remediation 360's own Feature requests page with Federation 360 chosen; anyone signed in there files a feature
// request or bug report as a numbered change request with their own sign-in, no role or PIM activation.
import { Field } from "../components/ui";
import { ActionButton } from "../components/busy";
import { usePref } from "../lib/store";
import { r360FeedbackUrl, R360_DEFAULT_URL } from "../lib/contain";

export const openFeedback = (base: string) => {
  const url = r360FeedbackUrl(base);
  const w = window.open(url, "_blank", "noopener");
  if (!w) throw new Error(`The browser blocked the new tab. Open this address yourself: ${url}`);
  return "Opened the ticket form in Remediation 360 in a new tab.";
};

export default function FeatureRequests() {
  const [r360Url, setR360Url] = usePref("remediation:url", R360_DEFAULT_URL);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Feature requests</h1>
          <p>
            Ask for a new Federation 360 feature or report a bug. It is filed as a change request in Remediation 360, the same as
            for every other 360 app, with your own sign-in so it shows who asked. No role and no PIM activation needed.
          </p>
        </div>
      </div>
      <div className="stack">
        <div className="row">
          <ActionButton className="btn primary" busy="Opening Remediation 360…" onClick={() => openFeedback(r360Url)}>Open the ticket form in Remediation 360</ActionButton>
        </div>
        <p className="small muted">
          It opens in a new tab with Federation 360 already chosen. If Remediation 360 asks you to sign in, use your work account;
          you come back to the form. What you type there is kept in that browser until it is filed. If the tab says it can't
          connect, Remediation 360 is not running at the address below: start it, or correct the address, and try again.
        </p>
        <Field id="feedback-remediation" label="Remediation 360 address" value={r360Url} onChange={setR360Url} placeholder={R360_DEFAULT_URL} />
      </div>
    </div>
  );
}
