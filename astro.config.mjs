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
				{ label: 'Explore', slug: 'explore' },
				{ label: 'What\'s New', slug: 'whats-new' },
			],
		}),
	],
});
