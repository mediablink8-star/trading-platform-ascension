import { spaceQueryClient } from "@hatch/space-sdk/client";
import { QueryClientProvider } from "@tanstack/react-query";
import { Component, StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./theme.css";
// Before rendering: stamps the device target on <html> (see spaceTarget.ts).
import { spaceView } from "./spaceTarget";
import { Widget } from "./Widget";

/* Last-resort display guard: a render throw anywhere in the tree must
   never present as a bare black screen (the page background is near-
   black, so an unmounted tree is indistinguishable from "not
   loading"). Accounts, agents and positions live server-side, so a
   reload always recovers the real state. */
class RootBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };
  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }
  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div style={{ minHeight: "100dvh", display: "flex", alignItems: "center", justifyContent: "center", padding: 24, background: "#08080d", color: "#f2f2f7", fontFamily: "system-ui, sans-serif" }}>
        <div style={{ maxWidth: 340, textAlign: "center" }}>
          <p style={{ fontWeight: 800, fontSize: 18, margin: 0 }}>The platform hit a display error</p>
          <p style={{ marginTop: 8, fontSize: 14, lineHeight: 1.5, color: "#8e8e9e" }}>
            Your accounts, agents and positions are safe on the server — this was a screen problem, not a trading one. Reload to pick everything back up.
          </p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            style={{ marginTop: 16, minHeight: 44, padding: "0 22px", borderRadius: 12, border: "none", background: "#ab9ff2", color: "#17122b", fontWeight: 800, fontSize: 15, cursor: "pointer" }}
          >
            Reload
          </button>
        </div>
      </div>
    );
  }
}

const rootEl = document.querySelector<HTMLElement>("[data-generated-space-root]");
if (!rootEl) {
  throw new Error("missing generated space root element");
}

// If you edit this file: keep `<QueryClientProvider client={spaceQueryClient}>`
// wrapping the app (every space shares the SDK's QueryClient), and keep
// BOTH the `hatch-space-root` class AND the `data-hatch-space-root`
// attribute on the outer div. The SDK styles select on
// `.hatch-space-root[data-hatch-space-root]` to apply mobile safe-area
// insets (notches, gesture bars, etc.), correct viewport sizing, and the
// hosting header/chrome offsets — dropping either breaks layout silently.
//
// The host opens the widget with `#hatch_view=widget`; it renders in the same
// frame as the app, in place of it.
createRoot(rootEl).render(
  <StrictMode>
    <QueryClientProvider client={spaceQueryClient}>
      <div className="hatch-space-root" data-hatch-space-root>
        <RootBoundary>{spaceView === "widget" ? <Widget /> : <App />}</RootBoundary>
      </div>
    </QueryClientProvider>
  </StrictMode>,
);
