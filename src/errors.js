import { STATUS_CODES } from 'node:http';

/** HTTP error that is safe to expose to the client. 5xx messages are hidden by default. */
export class HttpError extends Error {
  constructor(status, message, { expose = status < 500 } = {}) {
    super(message ?? STATUS_CODES[status] ?? 'Error');
    this.status = status;
    this.expose = expose;
  }
}
