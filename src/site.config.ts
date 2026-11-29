import type { AstroExpressiveCodeOptions } from "astro-expressive-code";
import type { Accent, SiteConfig, ThemeName } from "@/types";

export const siteConfig: SiteConfig = {
	url: "https://blog.circleo.us/",
	title: "circleous",
	author: "circleous",
	description: "security r&d; ctf player w/ valgrind; vuln research",
	lang: "en",
	ogLocale: "en_US",
	showLogo: true,
	// Date.prototype.toLocaleDateString() parameters, found in src/utils/date.ts.
	date: {
		options: {
			day: "numeric",
			month: "short",
			year: "numeric",
		},
	},
	// Accent used until a reader picks one in the theme picker. Must be a name from `accents`.
	defaultAccent: "teal",
};

export const menuLinks: { path: string; title: string }[] = [
	{ path: "/", title: "Home" },
	{ path: "/posts/", title: "Posts" },
	{ path: "/tags/", title: "Tags" },
	{ path: "/about/", title: "About" },
];

/*
	Reader-selectable accents for the light and dark themes (sepia has a fixed accent in global.css).
	Each value is tuned to reach at least 4.5:1 contrast against its theme's background,
	so re-check contrast when adding or changing one.
*/
export const accents: Accent[] = [
	{ name: "teal", label: "Teal", light: "oklch(50% 0.10 190)", dark: "oklch(80% 0.11 190)" },
	{ name: "blue", label: "Blue", light: "oklch(50% 0.15 255)", dark: "oklch(78% 0.12 255)" },
	{ name: "violet", label: "Violet", light: "oklch(50% 0.17 295)", dark: "oklch(78% 0.13 295)" },
	{ name: "rose", label: "Rose", light: "oklch(52% 0.17 10)", dark: "oklch(78% 0.13 10)" },
	{ name: "amber", label: "Amber", light: "oklch(52% 0.12 65)", dark: "oklch(82% 0.13 65)" },
	{ name: "green", label: "Green", light: "oklch(50% 0.12 150)", dark: "oklch(80% 0.13 150)" },
];

// Page background per theme. ThemeProvider.astro copies it into <meta name="theme-color"> to color the mobile browser bar.
// Keep each value equal to --color-global-bg for that theme in src/styles/global.css.
export const themeColors: Record<ThemeName, string> = {
	light: "#fbfaf7",
	sepia: "#f7eedb",
	dark: "#101317",
};

const codeThemeSelectors: Record<string, string> = {
	"github-light": "[data-theme='light']",
	"rose-pine-dawn": "[data-theme='sepia']",
	"tokyo-night": "[data-theme='dark']",
};

// https://expressive-code.com/reference/configuration/
export const expressiveCodeOptions: AstroExpressiveCodeOptions = {
	styleOverrides: {
		borderRadius: "6px",
		borderColor: "var(--color-border)",
		codeFontFamily: "var(--font-mono)",
		codeFontSize: "0.875rem",
		codeLineHeight: "1.65",
		codePaddingInline: "1rem",
		frames: {
			frameBoxShadowCssValue: "none",
		},
		uiFontFamily: "var(--font-sans)",
		uiLineHeight: "inherit",
	},
	themeCssSelector: (theme) => codeThemeSelectors[theme.name] ?? `[data-theme="${theme.name}"]`,
	themes: ["github-light", "rose-pine-dawn", "tokyo-night"],
	useDarkModeMediaQuery: false,
	useThemedScrollbars: false,
};
