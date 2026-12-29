// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	site: 'https://thecloud.events',
	redirects: {
		// ATT&CK v19 split Defense Evasion into Stealth + Defense Impairment
		'/tactics/defense-evasion': '/tactics/defense-impairment',
		// Consolidated duplicate AWS S3 lifecycle CloudTrail eventName pages
		'/events/aws-putbucketlifecycleconfiguration': '/events/aws-putbucketlifecycle/',
	},
	integrations: [
		starlight({
			title: 'TheCloud.Events',
			tableOfContents: false,
			head: [
				{
					tag: 'script',
					attrs: { type: 'application/ld+json' },
					content: JSON.stringify({
						'@context': 'https://schema.org',
						'@type': 'WebSite',
						name: 'TheCloud.Events',
						url: 'https://thecloud.events/',
						description:
							'Cloud security audit event catalog mapping AWS, Azure, and GCP events to MITRE ATT&CK tactics and techniques.',
						potentialAction: {
							'@type': 'SearchAction',
							target: 'https://thecloud.events/explore/?q={search_term_string}',
							'query-input': 'required name=search_term_string',
						},
					}),
				},
			],
			logo: {
				src: './src/assets/tce-logo.svg',
				alt: '',
			},
			components: {
				Header: './src/components/SkyHeader.astro',
				PageFrame: './src/components/SitePageFrame.astro',
			},
			customCss: [
				'@fontsource/ibm-plex-sans/400.css',
				'@fontsource/ibm-plex-sans/600.css',
				'@fontsource/ibm-plex-sans/700.css',
				'@fontsource/geist-mono/400.css',
				'@fontsource/geist-mono/500.css',
				'@fontsource/geist-mono/600.css',
				'@fontsource/geist-mono/700.css',
				'./src/styles/custom.css',
			],
			sidebar: [
				{ label: 'Home', slug: 'index' },
				{ label: 'Explore', slug: 'explore' },
			],
		}),
	],
});
