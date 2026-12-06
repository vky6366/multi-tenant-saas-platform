const REFRESH_LEEWAY_SECONDS = 60;
const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export class AuthService {
  constructor({ onAuthCleared } = {}) {
    this.onAuthCleared = onAuthCleared || (() => {});
    this._state = {
      authenticated: false,
      expiresAt: null,
      refreshIntervalSeconds: null,
      csrfToken: null,
      user: null,
    };
    this._refreshPromise = null;
    this._refreshTimer = null;
  }

  getState() {
    return { ...this._state };
  }

  setSession(payload) {
    const refreshInterval =
      typeof payload?.refresh_interval_seconds === "number" &&
      payload.refresh_interval_seconds > 0
        ? payload.refresh_interval_seconds
        : null;

    this._state = {
      authenticated: Boolean(payload?.authenticated),
      expiresAt: payload?.expires_at ?? null,
      refreshIntervalSeconds: refreshInterval,
      csrfToken: payload?.csrf_token ?? this._state.csrfToken,
      user: payload?.user ?? this._state.user,
    };
    this._scheduleProactiveRefresh();
    return this.getState();
  }

  clearState(reason = null) {
    this._clearRefreshTimer();
    this._state = {
      authenticated: false,
      expiresAt: null,
      refreshIntervalSeconds: null,
      csrfToken: null,
      user: null,
    };
    if (reason) {
      this.onAuthCleared(reason);
    }
  }

  async initialize() {
    try {
      const response = await fetch("/auth/session", {
        method: "GET",
        credentials: "same-origin",
      });
      if (!response.ok) {
        this.clearState();
        return this.getState();
      }

      const data = await response.json();
      if (!data.authenticated) {
        this.clearState();
        return this.getState();
      }

      this.setSession(data);

      if (data.needs_refresh || this._isExpiringSoon()) {
        await this.refreshSession();
      }

      return this.getState();
    } catch {
      this.clearState();
      return this.getState();
    }
  }

  _isExpiringSoon() {
    if (!this._state.authenticated || !this._state.expiresAt) {
      return false;
    }
    const nowSeconds = Date.now() / 1000;
    return this._state.expiresAt - nowSeconds <= REFRESH_LEEWAY_SECONDS;
  }

  _clearRefreshTimer() {
    if (this._refreshTimer !== null) {
      clearTimeout(this._refreshTimer);
      this._refreshTimer = null;
    }
  }

  _scheduleProactiveRefresh() {
    this._clearRefreshTimer();
    if (!this._state.authenticated || !this._state.expiresAt) {
      return;
    }

    const devSeconds = this._state.refreshIntervalSeconds;
    const delayMs = devSeconds
      ? Math.max(5000, devSeconds * 1000)
      : Math.max(
          1000,
          (this._state.expiresAt - REFRESH_LEEWAY_SECONDS - Date.now() / 1000) * 1000
        );

    if (devSeconds) {
      console.info(
        `[AuthService] Scheduled dev token refresh in ${Math.round(delayMs / 1000)}s`
      );
    } else {
      console.info(
        `[AuthService] Scheduled token refresh in ${Math.round(delayMs / 1000)}s (60s before expiry)`
      );
    }

    this._refreshTimer = setTimeout(() => {
      this.refreshSession().catch(() => {});
    }, delayMs);
  }

  async refreshSession() {
    // Single-flight lock ensures concurrent callers share one /auth/refresh request.
    if (this._refreshPromise) {
      return this._refreshPromise;
    }

    this._refreshPromise = (async () => {
      console.info("[AuthService] Starting automatic BFF session refresh");
      const headers = {
        "Content-Type": "application/json",
      };
      if (this._state.csrfToken) {
        headers["X-CSRF-Token"] = this._state.csrfToken;
      }

      const response = await fetch("/auth/refresh", {
        method: "POST",
        credentials: "same-origin",
        headers,
      });

      if (!response.ok) {
        console.warn(
          `[AuthService] BFF session refresh failed (status ${response.status}); clearing auth state`
        );
        this.clearState("Your session expired. Please sign in again.");
        throw new Error("Session refresh failed");
      }

      const data = await response.json();
      console.info(
        `[AuthService] BFF session refresh succeeded (expires_in=${data.expires_in}s)`
      );
      this.setSession(data);
      return data;
    })();

    try {
      return await this._refreshPromise;
    } finally {
      this._refreshPromise = null;
    }
  }

  async apiFetch(url, options = {}, _retried = false) {
    if (this._state.authenticated && this._isExpiringSoon()) {
      await this.refreshSession();
    }

    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (!headers.has("Content-Type") && options.body) {
      headers.set("Content-Type", "application/json");
    }
    if (STATE_CHANGING_METHODS.has(method) && this._state.csrfToken) {
      headers.set("X-CSRF-Token", this._state.csrfToken);
    }

    const response = await fetch(url, {
      ...options,
      method,
      headers,
      credentials: "same-origin",
    });

    if (response.status === 401 && !_retried && this._state.authenticated) {
      await this.refreshSession();
      return this.apiFetch(url, options, true);
    }

    return response;
  }

  async loginWithPassword(username, password) {
    const response = await fetch("/auth/login/password", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || "Authentication failed");
    }
    if (data.authenticated) {
      this.setSession(data);
    }
    return data;
  }

  async completeLoginNewPassword(username, challengeId, newPassword) {
    const response = await fetch("/auth/login/new-password", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username,
        challenge_id: challengeId,
        new_password: newPassword,
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || "Password update failed");
    }
    if (data.authenticated) {
      this.setSession(data);
    }
    return data;
  }

  async completeLoginMfa(username, challengeId, code) {
    const response = await fetch("/auth/login/mfa", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username,
        challenge_id: challengeId,
        code,
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || "MFA verification failed");
    }
    if (data.authenticated) {
      this.setSession(data);
    }
    return data;
  }

  async inviteLogin(username, temporaryPassword) {
    const response = await fetch("/auth/invite/login", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Auth-Mode": "bff",
      },
      body: JSON.stringify({
        username,
        temporary_password: temporaryPassword,
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || "Invitation login failed");
    }
    if (data.authenticated) {
      this.setSession(data);
    }
    return data;
  }

  async inviteComplete(username, challengeId, newPassword) {
    const response = await fetch("/auth/invite/complete", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Auth-Mode": "bff",
      },
      body: JSON.stringify({
        username,
        challenge_id: challengeId,
        new_password: newPassword,
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || "Invitation completion failed");
    }
    if (data.authenticated) {
      this.setSession(data);
    }
    return data;
  }

  async inviteMfa(username, challengeId, code) {
    const response = await fetch("/auth/invite/mfa", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Auth-Mode": "bff",
      },
      body: JSON.stringify({
        username,
        challenge_id: challengeId,
        code,
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || "MFA verification failed");
    }
    if (data.authenticated) {
      this.setSession(data);
    }
    return data;
  }

  async fetchCurrentUser() {
    const response = await this.apiFetch("/users/me", { method: "GET" });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || "Unable to load profile");
    }
    this._state.user = data;
    return data;
  }

  async setupMfa() {
    const response = await this.apiFetch("/auth/mfa/setup", { method: "POST" });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || "Unable to start MFA setup");
    }
    return data;
  }

  async verifyMfaSetup(code) {
    const response = await this.apiFetch("/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || "Unable to verify MFA code");
    }
    return data;
  }

  async logout() {
    try {
      await this.apiFetch("/auth/logout", { method: "POST" });
    } finally {
      this.clearState();
    }
  }
}
