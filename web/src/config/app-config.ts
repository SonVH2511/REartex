import packageJson from "../../package.json";

import { t } from "@/i18n";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "REartex",
  version: packageJson.version,
  copyright: `© ${currentYear}, REartex.`,
  meta: {
    title: t("REartex — Autonomous Reverse Engineering & Security Console"),
    description: t("Console for the LLM-driven autonomous reverse engineering and security analysis platform"),
  },
};
