import { defineCollection, z } from 'astro:content';

const events = defineCollection({
  type: 'content',
  schema: z.object({
    title: z.string(),
    description: z.string(),
    tactics: z.array(z.string()),
    csp: z.string(),
    tags: z.array(z.string()),
  }),
});

export const collections = {
  events,
};