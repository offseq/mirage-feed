import { SITE, esc } from "./html";

export const IP_PAGES = "latest/ip-pages.txt";
export const SITEMAP_MAX = 50_000;
const NS = 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"';

export type SitemapUrl = [path: string, lastmod: string | null];

export const ipShards = (count: number) => Math.ceil(count / SITEMAP_MAX);

const entry = (tag: string, [path, mod]: SitemapUrl) =>
  `<${tag}><loc>${esc(SITE + path)}</loc>${mod ? `<lastmod>${esc(mod)}</lastmod>` : ""}</${tag}>`;

const doc = (root: string, tag: string, urls: SitemapUrl[]) =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<${root} ${NS}>\n${urls.map((u) => entry(tag, u)).join("\n")}\n</${root}>\n`;

export const sitemapIndex = (maps: SitemapUrl[]) => doc("sitemapindex", "sitemap", maps);

export const urlset = (urls: SitemapUrl[]) => doc("urlset", "url", urls);

// The list holds IPv6 entries as /64 networks; their pages live at the bare prefix.
export const ipUrls = (list: string, shard: number, lastmod: string | null): SitemapUrl[] =>
  list
    .split("\n")
    .filter(Boolean)
    .slice((shard - 1) * SITEMAP_MAX, shard * SITEMAP_MAX)
    .map((v) => [`/ip/${v.replace(/\/64$/, "")}`, lastmod]);
