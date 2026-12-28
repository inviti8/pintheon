// Calls to the node. Every failure becomes an ApiError with a message that
// can be shown to the owner as it is.

export class ApiError extends Error {
    constructor(message, status, body) {
        super(message);
        this.status = status;
        this.body = body;
    }
}

const FALLBACK = {
    400: 'The node could not do that.',
    401: 'Your session has ended. Log in again.',
    403: 'That is not allowed right now. Reload the page and try again.',
    413: 'That file is too large.',
    429: 'Too many attempts. Wait a minute and try again.',
};

const read = async (response) => {
    let body = null;
    try {
        body = await response.json();
    } catch (e) {
        body = null;
    }
    if (!response.ok) {
        const message = (body && typeof body.error === 'string' && body.error) || FALLBACK[response.status] || 'The node reported an error (' + response.status + ').';
        throw new ApiError(message, response.status, body);
    }
    return body;
};

const send = async (url, options) => {
    let response;
    try {
        response = await fetch(url, { method: 'POST', credentials: 'same-origin', ...options });
    } catch (e) {
        throw new ApiError('Could not reach the node. Check that it is running.', 0, null);
    }
    return read(response);
};

export const getJson = (url) => send(url, { method: 'GET' });

export const postJson = (url, body) =>
    send(url, { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

export const postForm = (url, fields) => {
    const form = new FormData();
    for (const [name, value] of Object.entries(fields)) {
        if (value !== undefined && value !== null) form.append(name, value);
    }
    return send(url, { body: form });
};

// For a file the node sends back, such as a database download.
export const postBlob = async (url, body) => {
    let response;
    try {
        response = await fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    } catch (e) {
        throw new ApiError('Could not reach the node. Check that it is running.', 0, null);
    }
    if (!response.ok) return read(response);
    return response.blob();
};
