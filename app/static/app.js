import { AuthService } from "/static/auth.js";

const authView = document.getElementById("auth-view");
const dashboardView = document.getElementById("dashboard-view");
const topbarActions = document.getElementById("topbar-actions");
const alertBanner = document.getElementById("alert-banner");

const authHeading = document.getElementById("auth-heading");
const authSubheading = document.getElementById("auth-subheading");
const authTabs = document.getElementById("auth-tabs");
const tabSignIn = document.getElementById("tab-signin");
const tabInvite = document.getElementById("tab-invite");

const signinForm = document.getElementById("signin-form");
const inviteForm = document.getElementById("invite-form");
const newPasswordForm = document.getElementById("new-password-form");
const mfaChallengeForm = document.getElementById("mfa-challenge-form");

const dashEmail = document.getElementById("dash-email");
const dashTenant = document.getElementById("dash-tenant");
const dashRole = document.getElementById("dash-role");
const dashAuthStatus = document.getElementById("dash-auth-status");
const dashMfaStatus = document.getElementById("dash-mfa-status");
const dashRefreshStatus = document.getElementById("dash-refresh-status");

const mfaSetupStartBtn = document.getElementById("mfa-setup-start-btn");
const mfaEnrollForm = document.getElementById("mfa-enroll-form");
const mfaSecretDisplay = document.getElementById("mfa-secret-display");
const mfaEnrollCode = document.getElementById("mfa-enroll-code");

// In-memory challenge context only (never persisted or rendered in DOM).
let activeChallenge = null;
let currentMode = "signin";

const authService = new AuthService({
  onAuthCleared(message) {
    showAuthView();
    if (message) {
      showAlert(message, "error");
    }
  },
});

function showAlert(message, type = "error") {
  alertBanner.textContent = message;
  alertBanner.className = `alert alert-${type}`;
}

function clearAlert() {
  alertBanner.textContent = "";
  alertBanner.className = "alert hidden";
}

function setLoading(button, isLoading, defaultLabel, loadingLabel = "Please wait...") {
  if (!button) return;
  button.disabled = isLoading;
  button.textContent = isLoading ? loadingLabel : defaultLabel;
}

function showAuthStep(step) {
  signinForm.classList.add("hidden");
  inviteForm.classList.add("hidden");
  newPasswordForm.classList.add("hidden");
  mfaChallengeForm.classList.add("hidden");

  if (step === "signin") {
    authTabs.classList.remove("hidden");
    authHeading.textContent = "Sign in to your workspace";
    authSubheading.textContent =
      "Secure session authentication managed automatically by the backend.";
    signinForm.classList.remove("hidden");
  } else if (step === "invite") {
    authTabs.classList.remove("hidden");
    authHeading.textContent = "Accept your invitation";
    authSubheading.textContent =
      "Enter your username and temporary password to activate your account.";
    inviteForm.classList.remove("hidden");
  } else if (step === "new_password") {
    authTabs.classList.add("hidden");
    authHeading.textContent = "Set your permanent password";
    authSubheading.textContent = "Complete account setup to continue.";
    newPasswordForm.classList.remove("hidden");
  } else if (step === "mfa") {
    authTabs.classList.add("hidden");
    authHeading.textContent = "Two-factor verification";
    authSubheading.textContent = "Verify your identity with your authenticator app.";
    mfaChallengeForm.classList.remove("hidden");
  }
}

function showAuthView() {
  activeChallenge = null;
  dashboardView.classList.add("hidden");
  topbarActions.classList.add("hidden");
  authView.classList.remove("hidden");
  showAuthStep(currentMode);
}

async function showDashboard() {
  clearAlert();
  authView.classList.add("hidden");
  dashboardView.classList.remove("hidden");
  topbarActions.classList.remove("hidden");
  mfaEnrollForm.classList.add("hidden");

  try {
    const profile = await authService.fetchCurrentUser();
    dashEmail.textContent = profile.email || "—";
    dashTenant.textContent = profile.tenant_id || "—";
    dashRole.textContent = profile.role || "—";
    dashAuthStatus.textContent = profile.authenticated ? "Authenticated (ACTIVE)" : "Unauthenticated";
    if (profile.mfa_enabled === true) {
      dashMfaStatus.textContent = "Enabled (TOTP)";
    } else if (profile.mfa_enabled === false) {
      dashMfaStatus.textContent = "Not enabled";
    } else {
      dashMfaStatus.textContent = "Unavailable";
    }
    const { refreshIntervalSeconds } = authService.getState();
    dashRefreshStatus.textContent = refreshIntervalSeconds
      ? `Automatic (dev every ${refreshIntervalSeconds}s)`
      : "Automatic (60s before expiry)";
  } catch (err) {
    showAlert(err.message || "Unable to load profile", "error");
    showAuthView();
  }
}

async function handleChallengeOrSession(result, flow) {
  if (result.authenticated) {
    activeChallenge = null;
    await showDashboard();
    return;
  }

  if (result.challenge === "NEW_PASSWORD_REQUIRED") {
    activeChallenge = {
      flow,
      username: result.username,
      challengeId: result.challenge_id,
    };
    showAuthStep("new_password");
    return;
  }

  if (result.challenge === "SOFTWARE_TOKEN_MFA") {
    activeChallenge = {
      flow,
      username: result.username,
      challengeId: result.challenge_id,
    };
    showAuthStep("mfa");
    return;
  }

  throw new Error("Unsupported authentication challenge");
}

tabSignIn.addEventListener("click", () => {
  clearAlert();
  currentMode = "signin";
  tabSignIn.classList.add("active");
  tabInvite.classList.remove("active");
  tabSignIn.setAttribute("aria-selected", "true");
  tabInvite.setAttribute("aria-selected", "false");
  showAuthStep("signin");
});

tabInvite.addEventListener("click", () => {
  clearAlert();
  currentMode = "invite";
  tabInvite.classList.add("active");
  tabSignIn.classList.remove("active");
  tabInvite.setAttribute("aria-selected", "true");
  tabSignIn.setAttribute("aria-selected", "false");
  showAuthStep("invite");
});

signinForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  const btn = document.getElementById("signin-submit-btn");
  const username = document.getElementById("signin-username").value.trim();
  const password = document.getElementById("signin-password").value;

  if (!username || !password) {
    showAlert("Please enter your username and password.", "error");
    return;
  }

  setLoading(btn, true, "Sign in", "Signing in...");
  try {
    const result = await authService.loginWithPassword(username, password);
    document.getElementById("signin-password").value = "";
    await handleChallengeOrSession(result, "login");
  } catch (err) {
    showAlert(err.message, "error");
  } finally {
    setLoading(btn, false, "Sign in");
  }
});

inviteForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  const btn = document.getElementById("invite-submit-btn");
  const username = document.getElementById("invite-username").value.trim();
  const tempPassword = document.getElementById("invite-temp-password").value;

  if (!username || !tempPassword) {
    showAlert("Please enter your username and temporary password.", "error");
    return;
  }

  setLoading(btn, true, "Verify invitation", "Verifying...");
  try {
    const result = await authService.inviteLogin(username, tempPassword);
    document.getElementById("invite-temp-password").value = "";
    await handleChallengeOrSession(result, "invite");
  } catch (err) {
    showAlert(err.message, "error");
  } finally {
    setLoading(btn, false, "Verify invitation");
  }
});

newPasswordForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  if (!activeChallenge) {
    showAuthView();
    return;
  }

  const newPassword = document.getElementById("new-password-input").value;
  const confirmPassword = document.getElementById("confirm-password-input").value;
  if (newPassword !== confirmPassword) {
    showAlert("Passwords do not match.", "error");
    return;
  }

  const btn = document.getElementById("new-password-submit-btn");
  setLoading(btn, true, "Set password & continue", "Updating password...");
  try {
    const result =
      activeChallenge.flow === "invite"
        ? await authService.inviteComplete(
            activeChallenge.username,
            activeChallenge.challengeId,
            newPassword
          )
        : await authService.completeLoginNewPassword(
            activeChallenge.username,
            activeChallenge.challengeId,
            newPassword
          );
    document.getElementById("new-password-input").value = "";
    document.getElementById("confirm-password-input").value = "";
    await handleChallengeOrSession(result, activeChallenge.flow);
  } catch (err) {
    showAlert(err.message, "error");
  } finally {
    setLoading(btn, false, "Set password & continue");
  }
});

mfaChallengeForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  if (!activeChallenge) {
    showAuthView();
    return;
  }

  const code = document.getElementById("mfa-code-input").value.trim();
  if (!/^[0-9]{6}$/.test(code)) {
    showAlert("Enter a valid 6-digit authenticator code.", "error");
    return;
  }

  const btn = document.getElementById("mfa-submit-btn");
  setLoading(btn, true, "Verify code", "Verifying...");
  try {
    const result =
      activeChallenge.flow === "invite"
        ? await authService.inviteMfa(
            activeChallenge.username,
            activeChallenge.challengeId,
            code
          )
        : await authService.completeLoginMfa(
            activeChallenge.username,
            activeChallenge.challengeId,
            code
          );
    document.getElementById("mfa-code-input").value = "";
    await handleChallengeOrSession(result, activeChallenge.flow);
  } catch (err) {
    showAlert(err.message, "error");
  } finally {
    setLoading(btn, false, "Verify code");
  }
});

document.getElementById("new-password-cancel-btn").addEventListener("click", () => {
  clearAlert();
  showAuthView();
});

document.getElementById("mfa-cancel-btn").addEventListener("click", () => {
  clearAlert();
  showAuthView();
});

document.getElementById("dashboard-refresh-btn").addEventListener("click", () => {
  showDashboard();
});

async function handleLogout() {
  clearAlert();
  await authService.logout();
  showAuthView();
  showAlert("You have been signed out and your session has been revoked.", "success");
}

document.getElementById("dashboard-logout-btn").addEventListener("click", handleLogout);
document.getElementById("topbar-logout-btn").addEventListener("click", handleLogout);

mfaSetupStartBtn.addEventListener("click", async () => {
  clearAlert();
  setLoading(mfaSetupStartBtn, true, "Set up TOTP MFA", "Initializing...");
  try {
    const data = await authService.setupMfa();
    mfaSecretDisplay.value = data.secret || "";
    mfaEnrollForm.classList.remove("hidden");
  } catch (err) {
    showAlert(err.message, "error");
  } finally {
    setLoading(mfaSetupStartBtn, false, "Set up TOTP MFA");
  }
});

mfaEnrollForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  const code = mfaEnrollCode.value.trim();
  if (!/^[0-9]{6}$/.test(code)) {
    showAlert("Enter a valid 6-digit verification code.", "error");
    return;
  }

  const btn = document.getElementById("mfa-enroll-submit-btn");
  setLoading(btn, true, "Enable MFA", "Verifying...");
  try {
    await authService.verifyMfaSetup(code);
    mfaEnrollCode.value = "";
    mfaSecretDisplay.value = "";
    mfaEnrollForm.classList.add("hidden");
    await showDashboard();
    showAlert("MFA has been enabled on your account.", "success");
  } catch (err) {
    showAlert(err.message, "error");
  } finally {
    setLoading(btn, false, "Enable MFA");
  }
});

(async function bootstrap() {
  const session = await authService.initialize();
  if (session.authenticated) {
    await showDashboard();
  } else {
    showAuthView();
  }
})();
