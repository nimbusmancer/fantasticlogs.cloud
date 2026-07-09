// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	site: 'https://thecloud.events',
	redirects: {
		// ATT&CK v19 split Defense Evasion into Stealth + Defense Impairment
		'/tactics/defense-evasion': '/tactics/defense-impairment',
	},
	integrations: [
		starlight({
			title: 'TheCloud.Events',
			logo: {
				src: './src/assets/tce-logo.svg',
				alt: '',
			},
			customCss: [
				'@fontsource/ibm-plex-sans/400.css',
				'@fontsource/ibm-plex-sans/600.css',
				'@fontsource/ibm-plex-sans/700.css',
				'@fontsource/ibm-plex-mono/400.css',
				'@fontsource/ibm-plex-mono/500.css',
				'@fontsource/ibm-plex-mono/600.css',
				'./src/styles/custom.css',
			],
			sidebar: [
				{ label: 'Home', slug: 'index' },
				{ label: 'Events', slug: 'events' },
				{ label: 'MITRE Map', slug: 'mitre-map' },
				{
					label: 'Providers',
					items: [
						{ label: 'AWS', slug: 'csp/aws' },
						{ label: 'Azure', slug: 'csp/azure' },
						{ label: 'GCP', slug: 'csp/gcp' },
					],
				},
				{
					label: 'Tactics',
					collapsed: true,
					items: [
						{ label: 'Initial Access', slug: 'tactics/initial-access' },
						{ label: 'Execution', slug: 'tactics/execution' },
						{ label: 'Persistence', slug: 'tactics/persistence' },
						{ label: 'Privilege Escalation', slug: 'tactics/privilege-escalation' },
						{ label: 'Stealth', slug: 'tactics/stealth' },
						{ label: 'Defense Impairment', slug: 'tactics/defense-impairment' },
						{ label: 'Credential Access', slug: 'tactics/credential-access' },
						{ label: 'Discovery', slug: 'tactics/discovery' },
						{ label: 'Lateral Movement', slug: 'tactics/lateral-movement' },
						{ label: 'Collection', slug: 'tactics/collection' },
						{ label: 'Exfiltration', slug: 'tactics/exfiltration' },
						{ label: 'Impact', slug: 'tactics/impact' },
					],
				},
				{ label: 'What\'s New', slug: 'whats-new' },
			],
		}),
	],
});
