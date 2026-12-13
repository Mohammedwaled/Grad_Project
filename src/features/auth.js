const USERS_KEY = 'twinsec_users';

function readUsers() {
  try { return JSON.parse(localStorage.getItem(USERS_KEY)) || {}; }
  catch { return {}; }
}

async function hashPassword(email, password) {
  const bytes = new TextEncoder().encode(email + ':' + password);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map(byte => byte.toString(16).padStart(2, '0')).join('');
}

export function mountAuth({onSignIn}) {
  const login = document.getElementById('login-page');
  const workspace = document.getElementById('dashboard-page');
  const form = document.getElementById('login-form');
  const submit = document.getElementById('login-btn');
  const username = document.getElementById('username');
  const password = document.getElementById('password');
  const message = document.getElementById('error-message');

  function showMessage(text) {
    message.textContent = text;
    message.classList.toggle('hidden', !text);
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (submit.disabled) return;
    const email = username.value.trim().toLowerCase();
    const pass = password.value;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return showMessage('Enter a valid email address.');
    if (!pass) return showMessage('Enter your password.');
    const users = readUsers();
    if (!users[email] && (pass.length < 6 || !/[A-Z]/.test(pass) || !/\d/.test(pass))) {
      return showMessage('A new demo password needs 6+ characters, an uppercase letter and a number.');
    }
    submit.disabled = true;
    try {
      const hash = await hashPassword(email, pass);
      if (users[email] && users[email] !== hash) return showMessage('Incorrect email or password.');
      if (!users[email]) {
        users[email] = hash;
        localStorage.setItem(USERS_KEY, JSON.stringify(users));
      }
      password.value = '';
      showMessage('');
      login.classList.add('hidden');
      workspace.classList.remove('hidden');
      onSignIn();
    } catch {
      showMessage('Open the workspace on localhost or HTTPS and allow local browser storage.');
    } finally {
      submit.disabled = false;
    }
  });

  submit.disabled = false;

  document.querySelector('.btn-logout').addEventListener('click', () => {
    workspace.classList.add('hidden');
    login.classList.remove('hidden');
    password.value = '';
    showMessage('');
    username.focus();
  });
}
