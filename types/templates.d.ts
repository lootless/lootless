// Type declarations for "lootless/templates" (src/templates.js). Hand-written; keep in sync with the runtime.

export type TemplateEngine = 'ejs' | 'pug' | 'handlebars' | 'nunjucks';

export interface TemplatesOptions {
  /** The engine, installed in the app's node_modules. */
  engine: TemplateEngine;
  /** The views folder: render() reads templates below it, and only there. */
  views?: string;
  /** The project folder whose node_modules holds the engine. Default: found from views (or the working folder). */
  root?: string;
  /** A render that takes longer fails, and the worker is replaced. Default 1000. */
  timeoutMs?: number;
  /** The worker's heap limit, in MB. Default 64. */
  memoryMb?: number;
  /** Realms kept for templates given as strings (one per distinct template). Default: one per 8MB of memoryMb (8). */
  maxStrings?: number;
  /** Renders that may wait for the worker; past it a render fails at once. Default 256. */
  maxQueue?: number;
  /** The engine's options (JSON). */
  options?: Record<string, unknown>;
}

export interface Templates {
  readonly engine: TemplateEngine;
  /** Render a template of the views folder by name ('page', 'page.ejs', 'emails/welcome'). */
  render(name: string, data?: object): Promise<string>;
  /** Render a template given as a string, in a realm of its own. */
  renderString(source: string, data?: object): Promise<string>;
  /** An Express view engine: app.engine('ejs', templates.express). */
  express(file: string, data: object, callback: (err: Error | null, html?: string) => void): void;
  /** Stop the worker; pending renders fail. */
  close(): Promise<void>;
}

/**
 * Templates compiled at run time in a sealed realm inside a worker: the app's process generates no code, and a
 * template reaches neither the app's objects nor Node. Data is JSON-like (dates kept), the result a string.
 */
export declare function createTemplates(options: TemplatesOptions): Templates;
