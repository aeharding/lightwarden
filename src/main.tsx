import { render } from "preact";
import "./styles.css";
import { App } from "./App";
import {
  applyDocumentPrefs,
  detectServerSsoEnabled,
  loadInstanceConfig,
  mergePrefs,
  resolveEffectiveTheme,
} from "./lib/prefs";

async function bootstrap() {
  // Load /config.json and detect server SSO availability in parallel before first render
  // (zero FOUC/color flash and zero button layout shift).
  const [initialInstanceConfig, serverSsoEnabled] = await Promise.all([
    loadInstanceConfig(),
    detectServerSsoEnabled(),
  ]);
  const initialPrefs = mergePrefs(initialInstanceConfig);
  applyDocumentPrefs(initialPrefs, resolveEffectiveTheme(initialPrefs.theme));

  render(
    <App
      initialInstanceConfig={initialInstanceConfig}
      serverSsoEnabled={serverSsoEnabled}
    />,
    document.getElementById("app")!,
  );
}

void bootstrap();
