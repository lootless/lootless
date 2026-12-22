// Type declarations for "lootless/templates" (src/templates.js). Hand-written; keep in sync with the runtime.

export type TemplateEngine = 'ejs' | 'pug' | 'handlebars' | 'nunjucks';

/**
 * The tags that the HTML of renderString keeps, and the attributes of each. Other tags are dropped and their text kept;
 * script, style, svg, and the like are dropped with their content. Elements and attributes that cannot be made safe
 * (script, svg, form; on*, style, id) are an error here. 'any' keeps the author's markup as it is, scripts included.
 */
export type UserHtml = 'any' | { tags: Readonly<Record<string, readonly string[]>> };

/** What renderString keeps by default: text, headings, lists, tables, links, and images. */
export const USER_HTML: { readonly tags: Readonly<Record<string, readonly string[]>> };

export interface TemplatesOptions {
  /** The engine, installed in the app's node_modules. Leave it out to use renderString only. */
  engine?: TemplateEngine;
  /** The views folder: render() reads templates below it, and only there. */
  views?: string;
  /** The project folder whose node_modules holds the engine. Default: found from views (or the working folder). */
  root?: string;
  /** A render that takes longer fails, and the worker is replaced. Default 1000. */
  timeoutMs?: number;
  /** The worker's heap limit, in MB. Default 64. */
  memoryMb?: number;
  /** Renders that may wait for the worker; past it a render fails at once. Default 256. */
  maxQueue?: number;
  /** The engine's options (JSON). */
  options?: Record<string, unknown>;
  /** Bounds of renderString: template size (65536), block nesting (32), steps per render (100000), and the length of any string a render builds (1048576). */
  limits?: { templateBytes?: number; depth?: number; steps?: number; outputBytes?: number };
  /** The tags and attributes that renderString keeps. Default USER_HTML. */
  html?: UserHtml;
}

export interface Templates {
  readonly engine: TemplateEngine | undefined;
  /** Render a template of the views folder by name ('page', 'page.ejs', 'emails/welcome'). */
  render(name: string, data?: object): Promise<string>;
  /**
   * Render a template a user wrote, in a subset of Liquid that cannot run code: it reads only the data's own values,
   * escapes every output, and is bounded by limits. A mistake is an error with code ERR_LOOTLESS_TEMPLATE. The result
   * keeps only the tags and attributes that html allows (createTemplates' unless given here).
   */
  renderString(source: string, data?: object, options?: { html?: UserHtml }): Promise<string>;
  /** An Express view engine: app.engine('ejs', templates.express). */
  express(file: string, data: object, callback: (err: Error | null, html?: string) => void): void;
  /** Stop the worker; pending renders fail. */
  close(): Promise<void>;
}

/**
 * Templates compiled at run time in a sealed realm inside a worker: the app's process generates no code, and a
 * template reaches neither the app's objects nor Node. Data is JSON-like (dates kept), the result a string.
 */
export declare function createTemplates(options?: TemplatesOptions): Templates;
