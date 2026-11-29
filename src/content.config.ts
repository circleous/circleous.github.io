import { defineCollection } from "astro:content";
import { glob } from "astro/loaders";
import { z } from "astro/zod";

// the CMS list widget can leave blank items behind; an empty tag would produce a broken /tags// route
function normalizeTags(array: string[]) {
	return [...new Set(array.map((str) => str.trim().toLowerCase()).filter(Boolean))];
}

const titleSchema = z.string().max(60);
// ISO 639-1 code of the language the entry is written in; keep in sync with the CMS select options
const langSchema = z.enum(["en", "id"]).default("en");

const baseSchema = z.object({
	title: titleSchema,
});

const post = defineCollection({
	loader: glob({ base: "./content/posts", pattern: "**/*.{md,mdx}" }),
	schema: ({ image }) =>
		baseSchema.extend({
			description: z.string().optional(),
			coverImage: z
				.object({
					alt: z.string(),
					src: image(),
				})
				.optional(),
			draft: z.boolean().default(false),
			lang: langSchema,
			ogImage: z.string().optional(),
			tags: z.array(z.string()).default([]).transform(normalizeTags),
			publishDate: z
				.string()
				.or(z.date())
				.transform((val) => new Date(val)),
			updatedDate: z
				.string()
				.or(z.date())
				.optional()
				.transform((val) => (val ? new Date(val) : undefined)),
			pinned: z.boolean().default(false),
		}),
});

// standalone pages such as /about/, one Markdown file each
const page = defineCollection({
	loader: glob({ base: "./content/pages", pattern: "**/*.{md,mdx}" }),
	schema: z.object({
		title: titleSchema,
		description: z.string().optional(),
	}),
});

const tag = defineCollection({
	loader: glob({ base: "./content/tags", pattern: "**/*.{md,mdx}" }),
	schema: z.object({
		title: titleSchema.optional(),
		description: z.string().optional(),
	}),
});

export const collections = { post, page, tag };
