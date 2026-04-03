// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	site: 'https://thecloud.events',
	integrations: [
		starlight({
			title: 'TheCloud.Events',
			customCss: [
				'./src/styles/custom.css',
			],
			sidebar: [
				{
					label: 'Overview',
					items: [
						{ label: 'Home', slug: 'index' },
						{ label: 'MITRE Map', slug: 'mitre-map' },
						{ label: 'What\'s New', slug: 'whats-new' },
					],
				},
				{
					label: 'Tactics',
					items: [
						{ label: 'Initial Access', slug: 'tactics/initial-access' },
						{ label: 'Execution', slug: 'tactics/execution' },
						{ label: 'Persistence', slug: 'tactics/persistence' },
						{ label: 'Privilege Escalation', slug: 'tactics/privilege-escalation' },
						{ label: 'Defense Evasion', slug: 'tactics/defense-evasion' },
						{ label: 'Credential Access', slug: 'tactics/credential-access' },
						{ label: 'Discovery', slug: 'tactics/discovery' },
						{ label: 'Lateral Movement', slug: 'tactics/lateral-movement' },
						{ label: 'Collection', slug: 'tactics/collection' },
						{ label: 'Exfiltration', slug: 'tactics/exfiltration' },
						{ label: 'Impact', slug: 'tactics/impact' },
					],
				},
				{
					label: 'Cloud Providers',
					items: [
						{ label: 'AWS', slug: 'csp/aws' },
						{ label: 'Azure', slug: 'csp/azure' },
						{ label: 'GCP', slug: 'csp/gcp' },
					],
				},
				{
					label: 'Events',
					slug: 'events',
				},
			],
		}),
	],
});
