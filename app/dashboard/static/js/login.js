'use strict';

const API_BASE = '/api/v1';

const loginForm    = document.getElementById('login-form');
const mfaForm      = document.getElementById('mfa-form');
const loginError   = document.getElementById('login-error');
const mfaError     = document.getElementById('mfa-error');
const loginBtn     = document.getElementById('login-btn');
const mfaBtn       = document.getElementById('mfa-btn');
const backToLogin  = document.getElementById('back-to-login');

let pendingMfaToken = null;
let pendingUsername = null;

if (loginForm) {
  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    loginError.textContent = '';
    loginBtn.classList.add('loading');
    loginBtn.disabled = true;

    const username = document.getElementById('username').value.trim();
    const password = document.getElementById('password').value;

    try {
      const resp = await fetch(`${API_BASE}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });

      if (resp.status === 202) {
        const data = await resp.json();
        if (data.mfa_required) {
          pendingMfaToken = data.mfa_token;
          pendingUsername = username;
          loginForm.style.display = 'none';
          mfaForm.style.display = 'block';
          document.getElementById('otp').focus();
          return;
        }
      }

      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        loginError.textContent = err.detail || 'Invalid credentials.';
        return;
      }

      const data = await resp.json();
      finishLogin(data.access_token, data.refresh_token, username);
    } catch (err) {
      loginError.textContent = 'Connection error. Please try again.';
    } finally {
      loginBtn.classList.remove('loading');
      loginBtn.disabled = false;
    }
  });
}

if (mfaForm) {
  mfaForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    mfaError.textContent = '';
    mfaBtn.classList.add('loading');
    mfaBtn.disabled = true;

    const otp = document.getElementById('otp').value.trim();

    try {
      const resp = await fetch(`${API_BASE}/auth/login/mfa`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfa_token: pendingMfaToken, otp: otp }),
      });

      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        mfaError.textContent = err.detail || 'Invalid OTP.';
        return;
      }

      const data = await resp.json();
      finishLogin(data.access_token, data.refresh_token, pendingUsername);
    } catch (err) {
      mfaError.textContent = 'Connection error. Please try again.';
    } finally {
      mfaBtn.classList.remove('loading');
      mfaBtn.disabled = false;
    }
  });

  backToLogin.addEventListener('click', () => {
    pendingMfaToken = null;
    pendingUsername = null;
    mfaForm.style.display = 'none';
    loginForm.style.display = 'block';
    document.getElementById('otp').value = '';
    document.getElementById('password').value = '';
  });
}

function finishLogin(access, refresh, username) {
  localStorage.setItem('ss_token', access);
  localStorage.setItem('ss_refresh', refresh);
  localStorage.setItem('ss_user', username);
  window.location.href = '/dashboard';
}
