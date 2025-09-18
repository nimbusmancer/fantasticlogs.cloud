// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	integrations: [
		starlight({
			title: 'Security Framework',
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/withastro/starlight' }],
			sidebar: [
				{
					label: 'Overview',
					items: [
						{ label: 'Home', slug: 'index' },
					],
				},
				{
					label: 'Tactics',
					items: [
						{ label: 'Initial Access', slug: 'tactics/initial-access' },
						{ label: 'Persistence', slug: 'tactics/persistence' },
						{ label: 'Credential Access', slug: 'tactics/credential-access' },
						{ label: 'Lateral Movement', slug: 'tactics/lateral-movement' },
						{ label: 'Collection', slug: 'tactics/collection' },
						{ label: 'Defense Evasion', slug: 'tactics/defense-evasion' },
						{ label: 'Impact', slug: 'tactics/impact' },
					],
				},
				{
					label: 'All Events',
					slug: 'events',
				},
			],
		}),
	],
});
