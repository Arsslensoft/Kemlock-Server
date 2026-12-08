// The /kem/v1/webauthn connector page's script. A Kemlock client that isn't a page of this server
// (the browser extension) opens the page with the request in the URL fragment, which never goes to
// a server; the page asks the person's passkey or security key for an answer, for this server's
// relying party, and hands the answer back to the extension, never anywhere else:
//
//   #options=<base64url JSON of the server's PublicKeyCredentialRequestOptions>
//   &state=<what the caller wants echoed, up to 256 URL-safe characters>
//   &redirect=<the extension's own redirect address, on the server's allowlist, or the Kemlock app's
//              own callback, exactly `kemlock://sso`: the app is not a page and opens this page in the
//              system's auth session (ASWebAuthenticationSession on iOS, a Custom Tab on Android).
//              That callback only ever carries the result of `mode=create`: on Android any app
//              can claim the `kemlock` scheme, so an assertion (and the PRF output that opens the
//              vault) is never sent there, and `get` for it is refused as `invalid` before any
//              prompt>
//   &extension=<a Chromium extension id on the allowlist, when the caller opened this page and
//               wants window.postMessage instead of a redirect>
//   &prf=0  (leave it out to also ask for the PRF output that opens the vault)
//   &mode=create  (leave it out, or `get`, to ask for an assertion as above; `create` makes a
//                  credential instead: `options` is then the server's
//                  PublicKeyCredentialCreationOptions, every binary value base64url, and its
//                  rp.id, when it has one, must be this page's own host; with prf left out the
//                  page makes a passkey that can open the vault, with `prf=0` a security key)
//
// The answer is a base64url JSON in `#result=...&state=...` of the extension's redirect address, or
// in a message to the opener. The app's callback gets it in the query instead,
// `kemlock://sso?result=...&state=...`: the app's native sheets read the callback's `state` from the
// query (as they do for single sign-on), so the fragment would not reach them. The body is: { state, credential, prf? } or { state, error } where error is
// "cancelled", "unavailable", "invalid" or, in create mode, "exists" (the authenticator already holds
// a credential the options listed in excludeCredentials). In create mode `credential` is the new credential as
// PublicKeyCredential.toJSON() writes it (attestationObject, clientDataJSON, transports), with the
// PRF output taken out of its extension results and sent as `prf` only. A person who dismisses the prompt can try again in the
// page; nothing is sent until there is an answer or a failure that retrying won't fix.
// No inline script: this file is the only script, and the page's CSP allows nothing else.
'use strict';

(function () {
  var CHROMIUM_HOST = '.chromiumapp.org';
  var FIREFOX_HOST = '.extensions.allizom.org';
  var REDIRECT_PATHS = ['/', '/sso'];
  // The Kemlock app's callback. It is compared as text, never parsed: only these exact characters.
  var APP_REDIRECT = 'kemlock://sso';
  var PRF_SALT = 'kemlock/v1/prf-salt';
  var STATE_PATTERN = /^[A-Za-z0-9._~-]{0,256}$/;
  var ID_PATTERN = /^[a-z0-9]{1,64}$/;

  var statusLine = document.getElementById('status');
  var retry = document.getElementById('retry');
  var meta = document.querySelector('meta[name="kemlock-extension-ids"]');
  var allowed = (meta ? meta.getAttribute('content') || '' : '')
    .split(',')
    .map(function (id) {
      return id.trim().toLowerCase();
    })
    .filter(function (id) {
      return ID_PATTERN.test(id);
    });

  function say(text) {
    statusLine.textContent = text;
  }

  function encode(bytes) {
    var text = '';
    for (var i = 0; i < bytes.length; i += 1) text += String.fromCharCode(bytes[i]);
    return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function decode(text) {
    if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('invalid');
    var padded = text.replace(/-/g, '+').replace(/_/g, '/');
    while (padded.length % 4 !== 0) padded += '=';
    var raw = atob(padded);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i += 1) out[i] = raw.charCodeAt(i);
    return out;
  }

  // Whether `text` is exactly the Kemlock app's callback, or an extension's redirect address that the admin named: https, the
  // Chromium or Firefox host of an id on the list, the path / or /sso, and nothing else. Anything
  // else, an unlisted id included, gets no answer, so another extension can't read it.
  // The address is rebuilt from the list's own id, host and path, never the caller's text, so
  // nothing the caller wrote reaches the redirect. `null` for anything else.
  function redirectTarget(text) {
    if (text === APP_REDIRECT) return APP_REDIRECT;
    var url;
    try {
      url = new URL(text);
    } catch (e) {
      return null;
    }
    if (url.href !== text || url.protocol !== 'https:') return null;
    if (url.username || url.password || url.port || url.search || url.hash) return null;
    var path = REDIRECT_PATHS[REDIRECT_PATHS.indexOf(url.pathname)];
    if (path === undefined) return null;
    var host = url.hostname;
    var suffix = null;
    if (host.endsWith(CHROMIUM_HOST)) suffix = CHROMIUM_HOST;
    else if (host.endsWith(FIREFOX_HOST)) suffix = FIREFOX_HOST;
    if (suffix === null) return null;
    var id = allowed[allowed.indexOf(host.slice(0, -suffix.length))];
    if (id === undefined) return null;
    return 'https://' + id + suffix + path;
  }

  // Where the answer goes: a redirect on the allowlist, else the opener when it is an allowlisted
  // Chromium extension. `null` when the caller named neither, or one that isn't allowed.
  function deliveryOf(params) {
    var redirect = params.get('redirect');
    if (redirect !== null) {
      var target = redirectTarget(redirect);
      return target === null ? null : { redirect: target };
    }
    var id = params.get('extension');
    if (id && allowed.indexOf(id) >= 0 && window.opener) return { origin: 'chrome-extension://' + id };
    return null;
  }

  // The server sends options as `{ publicKey: {...} }` or bare, with every binary value base64url;
  // credentials.get wants buffers.
  function requestOptions(options) {
    var inner = options && typeof options.publicKey === 'object' && options.publicKey ? options.publicKey : options;
    if (!inner || typeof inner !== 'object') throw new Error('invalid');
    var result = Object.assign({}, inner);
    result.challenge = decode(inner.challenge);
    var list = Array.isArray(inner.allowCredentials) ? inner.allowCredentials : [];
    result.allowCredentials = list.map(function (entry) {
      return Object.assign({}, entry, { id: decode(entry.id) });
    });
    return result;
  }

  function encodeCredential(credential) {
    var response = credential.response;
    var out = {
      id: credential.id,
      rawId: encode(new Uint8Array(credential.rawId)),
      type: credential.type,
      response: {
        authenticatorData: encode(new Uint8Array(response.authenticatorData)),
        clientDataJSON: encode(new Uint8Array(response.clientDataJSON)),
        signature: encode(new Uint8Array(response.signature)),
      },
      clientExtensionResults: credential.getClientExtensionResults(),
    };
    if (credential.authenticatorAttachment) out.authenticatorAttachment = credential.authenticatorAttachment;
    if (response.userHandle) out.response.userHandle = encode(new Uint8Array(response.userHandle));
    return out;
  }

  // The creation options of the server, as `{ publicKey: {...} }` or bare, with every binary value
  // base64url; credentials.create wants buffers. The relying party is this page's own host and
  // nothing else: options that name another rp id are refused, never rewritten.
  function creationOptions(options) {
    var inner = options && typeof options.publicKey === 'object' && options.publicKey ? options.publicKey : options;
    if (!inner || typeof inner !== 'object' || Array.isArray(inner)) throw new Error('invalid');
    var rp = inner.rp;
    if (!rp || typeof rp !== 'object' || typeof rp.name !== 'string') throw new Error('invalid');
    if (rp.id !== undefined && rp.id !== window.location.hostname) throw new Error('invalid');
    var user = inner.user;
    if (!user || typeof user !== 'object' || typeof user.name !== 'string') throw new Error('invalid');
    if (user.displayName !== undefined && typeof user.displayName !== 'string') throw new Error('invalid');
    var result = Object.assign({}, inner);
    result.rp = Object.assign({}, rp, { id: window.location.hostname });
    result.challenge = decode(inner.challenge);
    result.user = Object.assign({}, user, { id: decode(user.id) });
    var excluded = Array.isArray(inner.excludeCredentials) ? inner.excludeCredentials : [];
    result.excludeCredentials = excluded.map(function (entry) {
      return Object.assign({}, entry, { id: decode(entry.id) });
    });
    // Whatever extensions the server asked for stay, except PRF, which only this page decides.
    var extensions = Object.assign({}, inner.extensions);
    delete extensions.prf;
    result.extensions = extensions;
    return result;
  }

  // The new credential as PublicKeyCredential.toJSON() writes it, or the same by hand for a
  // browser that has no toJSON. The PRF output is not part of it: it goes in `prf`, once.
  function encodeNewCredential(credential) {
    var out;
    if (typeof credential.toJSON === 'function') {
      out = credential.toJSON();
    } else {
      var response = credential.response;
      out = {
        id: credential.id,
        rawId: encode(new Uint8Array(credential.rawId)),
        type: credential.type,
        response: {
          attestationObject: encode(new Uint8Array(response.attestationObject)),
          clientDataJSON: encode(new Uint8Array(response.clientDataJSON)),
          transports: typeof response.getTransports === 'function' ? response.getTransports() : [],
        },
        clientExtensionResults: {},
      };
      if (credential.authenticatorAttachment) out.authenticatorAttachment = credential.authenticatorAttachment;
    }
    var results = out.clientExtensionResults;
    if (results && typeof results === 'object' && results.prf && typeof results.prf === 'object') {
      results.prf = { enabled: results.prf.enabled === true };
    }
    return out;
  }

  async function prfSaltHash() {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(PRF_SALT)));
  }

  // Makes a credential for this page's host. An authenticator that supports PRF but doesn't
  // evaluate it when it makes a credential is asked once more, with a challenge that goes nowhere,
  // for the output; if that is dismissed the credential is still made, it just won't open a vault.
  async function make(options, withPrf) {
    var publicKey = creationOptions(options);
    var first = null;
    if (withPrf) {
      first = await prfSaltHash();
      publicKey.extensions.prf = { eval: { first: first } };
    }
    var credential = await navigator.credentials.create({ publicKey: publicKey });
    if (!credential) throw new DOMException('no answer', 'NotAllowedError');
    var answer = { credential: encodeNewCredential(credential) };
    if (!withPrf) return answer;
    var results = credential.getClientExtensionResults();
    var prf = results.prf || {};
    if (prf.results && prf.results.first) {
      answer.prf = encode(new Uint8Array(prf.results.first));
    } else if (prf.enabled) {
      say('Touch your passkey once more to finish setting it up.');
      try {
        var again = await navigator.credentials.get({
          publicKey: {
            challenge: crypto.getRandomValues(new Uint8Array(32)),
            rpId: window.location.hostname,
            userVerification: 'required',
            allowCredentials: [{ type: 'public-key', id: credential.rawId }],
            extensions: { prf: { eval: { first: first } } },
          },
        });
        var got = again ? again.getClientExtensionResults() : {};
        if (got.prf && got.prf.results && got.prf.results.first) {
          answer.prf = encode(new Uint8Array(got.prf.results.first));
        }
      } catch (e) {
        // The credential is made; it just won't open the vault.
      }
    }
    return answer;
  }

  async function ask(options, withPrf) {
    var publicKey = requestOptions(options);
    if (withPrf) {
      var salt = new TextEncoder().encode(PRF_SALT);
      var first = new Uint8Array(await crypto.subtle.digest('SHA-256', salt));
      publicKey.extensions = Object.assign({}, publicKey.extensions, { prf: { eval: { first: first } } });
    }
    var credential = await navigator.credentials.get({ publicKey: publicKey });
    if (!credential) throw new DOMException('no answer', 'NotAllowedError');
    var answer = { credential: encodeCredential(credential) };
    var results = credential.getClientExtensionResults();
    if (withPrf && results.prf && results.prf.results && results.prf.results.first) {
      answer.prf = encode(new Uint8Array(results.prf.results.first));
    }
    return answer;
  }

  function reason(error) {
    if (error && (error.name === 'NotAllowedError' || error.name === 'AbortError')) return 'cancelled';
    // Creating: the authenticator already holds a credential from excludeCredentials
    if (error && error.name === 'InvalidStateError') return 'exists';
    if (error && error.message === 'invalid') return 'invalid';
    return 'unavailable';
  }

  // Whether a payload holds an assertion (a sign-in answer) rather than a new credential.
  function carriesAssertion(payload) {
    var response = payload && payload.credential && payload.credential.response;
    return !!response && (response.signature !== undefined || response.authenticatorData !== undefined);
  }

  function deliver(delivery, state, payload) {
    // The app's callback is a scheme any Android app can claim: only a new credential goes there,
    // never an assertion, whatever got this far.
    if (delivery.redirect === APP_REDIRECT && carriesAssertion(payload)) payload = { error: 'invalid' };
    var body = Object.assign({ state: state }, payload);
    if (delivery.redirect) {
      var text = encode(new TextEncoder().encode(JSON.stringify(body)));
      var tail = 'result=' + text + (state ? '&state=' + encodeURIComponent(state) : '');
      // The app's callback reads a query; an extension's address a fragment
      var address = delivery.redirect + (delivery.redirect === APP_REDIRECT ? '?' : '#') + tail;
      if (delivery.redirect === APP_REDIRECT) {
        // A browser may refuse to open an app by script once the person's touch is old: a link they tap is theirs
        var back = document.createElement('a');
        back.href = address;
        back.textContent = 'Return to Kemlock';
        document.body.appendChild(back);
        say('Done. If Kemlock does not open by itself, tap the link below.');
        // The result is in the link: it does not stay there once the page is left or a minute has passed
        var clearBack = function () {
          back.removeAttribute('href');
          if (back.parentNode) back.parentNode.removeChild(back);
          say('Done. You can close this window.');
        };
        window.setTimeout(clearBack, 60000);
        window.addEventListener('pagehide', clearBack);
      }
      window.location.replace(address);
      return;
    }
    window.opener.postMessage({ type: 'kemlock-webauthn', body: body }, delivery.origin);
    say('Done. You can close this tab.');
    window.close();
  }

  // What the page says it is doing, so the person knows what the prompt is for.
  function creatingText(withPrf) {
    var host = window.location.hostname;
    return withPrf
      ? 'Creating a passkey for ' + host + ' in your Kemlock account. Follow your browser\'s prompt.'
      : 'Adding a security key to your Kemlock account on ' + host + '. Follow your browser\'s prompt.';
  }

  async function attempt(params, delivery, state) {
    retry.hidden = true;
    var mode = params.get('mode');
    var withPrf = params.get('prf') !== '0';
    var creating = mode === 'create';
    say(creating ? creatingText(withPrf) : 'Waiting for your passkey or security key.');
    var payload;
    try {
      if (mode !== null && mode !== 'get' && !creating) throw new Error('invalid');
      // The app's callback gets a new credential and never an assertion or a PRF evaluation of one
      if (delivery.redirect === APP_REDIRECT && !creating) throw new Error('invalid');
      var options = JSON.parse(new TextDecoder().decode(decode(params.get('options') || '')));
      payload = creating ? await make(options, withPrf) : await ask(options, withPrf);
    } catch (error) {
      payload = { error: reason(error) };
    }
    if (payload.error === 'cancelled') {
      say(creating ? (withPrf ? 'The passkey was not created.' : 'The security key was not added.') : 'The passkey was not used.');
      retry.hidden = false;
      retry.onclick = function () {
        attempt(params, delivery, state);
      };
      return;
    }
    deliver(delivery, state, payload);
  }

  var params = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  // The request is only for this page: keep it out of the history.
  window.history.replaceState(null, '', window.location.pathname);
  var state = params.get('state') || '';
  var delivery = deliveryOf(params);
  if (!delivery || !STATE_PATTERN.test(state)) {
    say('This page was opened without a valid way back to the extension, so it does nothing.');
  } else {
    attempt(params, delivery, state);
  }
})();
