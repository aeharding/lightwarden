import { render } from "preact";
import "./styles.css";
import { App } from "./App";
import {
  applyDocumentPrefs,
  loadInstanceConfig,
  mergePrefs,
  resolveEffectiveTheme,
} from "./lib/prefs";

async function bootstrap() {
  // Load /config.json before first render so the very first painted frame already uses
  // the instance's theme, accent color, title, and welcome artwork (zero FOUC/color flash).
  const initialInstanceConfig = await loadInstanceConfig();
  const initialPrefs = mergePrefs(initialInstanceConfig);
  applyDocumentPrefs(initialPrefs, resolveEffectiveTheme(initialPrefs.theme));

  render(
    <App initialInstanceConfig={initialInstanceConfig} />,
    document.getElementById("app")!,
  );
}

void bootstrap();
