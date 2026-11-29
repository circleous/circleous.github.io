import type { Config } from "tailwindcss";

export default {
	plugins: [require("@tailwindcss/typography")],
	theme: {
		extend: {
			typography: () => ({
				DEFAULT: {
					css: {
						fontFamily: "var(--font-serif)",
						fontSize: "1.0625rem",
						lineHeight: "1.7",
						a: {
							fontWeight: "inherit",
							textDecorationColor: "color-mix(in oklch, var(--color-accent) 40%, transparent)",
							textUnderlineOffset: "3px",
							"&:hover": {
								"@media (hover: hover)": {
									textDecorationColor: "var(--color-accent)",
									textDecorationThickness: "2px",
								},
							},
						},
						"h1, h2, h3, h4": {
							fontWeight: "600",
							letterSpacing: "-0.01em",
						},
						blockquote: {
							borderInlineStartWidth: "2px",
							fontStyle: "normal",
							fontWeight: "inherit",
							color: "var(--color-muted)",
						},
						"blockquote p:first-of-type::before": { content: "none" },
						"blockquote p:last-of-type::after": { content: "none" },
						code: {
							fontWeight: "400",
							fontSize: "0.85em",
							background: "var(--color-surface)",
							border: "1px solid var(--color-border)",
							borderRadius: "4px",
							padding: "0.1em 0.35em",
						},
						"code::before": { content: "none" },
						"code::after": { content: "none" },
						"a code, h1 code, h2 code, h3 code, h4 code": {
							color: "inherit",
						},
						kbd: {
							fontFamily: "var(--font-mono)",
							background: "var(--color-surface)",
							border: "1px solid var(--color-border)",
							boxShadow: "none",
						},
						hr: {
							borderTopStyle: "dashed",
						},
						img: {
							borderRadius: "6px",
						},
						strong: {
							fontWeight: "650",
						},
						sup: {
							marginInlineStart: "calc(var(--spacing) * 0.5)",
							a: {
								"&:after": {
									content: "']'",
								},
								"&:before": {
									content: "'['",
								},
								"&:hover": {
									"@media (hover: hover)": {
										color: "var(--color-link)",
									},
								},
							},
						},
						/* Table */
						table: {
							fontFamily: "var(--font-sans)",
							fontSize: "0.9em",
						},
						"tbody tr": {
							borderBottomWidth: "none",
						},
						tfoot: {
							borderTop: "1px dashed var(--color-border)",
						},
						thead: {
							borderBottomWidth: "none",
						},
						"thead th": {
							borderBottom: "1px dashed var(--color-border)",
							fontWeight: "600",
						},
						'th[align="center"], td[align="center"]': {
							"text-align": "center",
						},
						'th[align="right"], td[align="right"]': {
							"text-align": "right",
						},
						'th[align="left"], td[align="left"]': {
							"text-align": "left",
						},
						".expressive-code, .admonition, .github-card": {
							marginTop: "calc(var(--spacing)*5)",
							marginBottom: "calc(var(--spacing)*5)",
						},
						".expressive-code": {
							fontSize: "0.875rem",
						},
					},
				},
				lg: {
					css: {
						fontSize: "1.125rem",
						lineHeight: "1.75",
						code: {
							fontSize: "0.85em",
						},
					},
				},
				sm: {
					css: {
						fontSize: "0.9375rem",
						code: {
							fontSize: "0.85em",
							fontWeight: "400",
						},
					},
				},
			}),
		},
	},
} satisfies Config;
