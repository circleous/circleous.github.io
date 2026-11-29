import { html } from "satori-html";
import { siteConfig } from "@/site.config";

// Dark theme colours from src/styles/global.css (satori needs literal hex values).
// Use https://og-playground.vercel.app/ to iterate on the design.
export const ogMarkup = (title: string, pubDate: string) =>
	html`<div tw="flex flex-col w-full h-full bg-[#101317] text-[#9b9fa5]">
		<div tw="flex flex-col flex-1 w-full p-16 justify-center">
			<p tw="text-2xl mb-6">${pubDate}</p>
			<h1 tw="text-6xl font-bold leading-snug text-[#e6e4df]">${title}</h1>
		</div>
		<div tw="flex items-center justify-between w-full px-16 py-10 border-t-4 border-[#59d4cd] text-[#e6e4df]">
			<p tw="text-3xl font-semibold">${siteConfig.title}</p>
			<p tw="text-2xl">${new URL(siteConfig.url).host}</p>
		</div>
	</div>`;
