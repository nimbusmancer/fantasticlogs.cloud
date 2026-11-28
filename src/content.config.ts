import { defineCollection, z } from 'astro:content';
import { docsLoader } from '@astrojs/starlight/loaders';
import { docsSchema } from '@astrojs/starlight/schema';

const eventsCollection = defineCollection({
	type: 'content',
	schema: z.object({
		title: z.string(),
		description: z.string(),
		tactics: z.array(z.string()),
		techniques: z.array(z.string()).optional(),
		csp: z.enum(['AWS', 'Azure', 'GCP', 'CSP', 'Other']).optional(),
		service: z.string().optional(),
		tags: z.array(z.string()).optional(),
		reviewNote: z.string().optional(),
	}),
});

export const collections = {
	docs: defineCollection({ loader: docsLoader(), schema: docsSchema() }),
	events: eventsCollection,
};
