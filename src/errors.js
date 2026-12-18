import { STATUS_CODES } from 'node:http';

/** 클라이언트에 노출해도 되는 HTTP 에러. 5xx 메시지는 기본적으로 숨겨진다. */
export class HttpError extends Error {
  constructor(status, message, { expose = status < 500 } = {}) {
    super(message ?? STATUS_CODES[status] ?? 'Error');
    this.status = status;
    this.expose = expose;
  }
}
