import { defineCollection, z } from 'astro:content';

const events = defineCollection({
  type: 'content',
  schema: z.object({
    title: z.string(),
    description: z.string(),
    tactics: z.array(z.string()),
    techniques: z.array(z.string()).optional(),
    csp: z.string(),
    service: z.string(),
    tags: z.array(z.string()),
  }),
});

export const collections = {
  events,
};