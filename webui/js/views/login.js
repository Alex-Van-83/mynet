/**
 * Экран авторизации MyNet (вход по паролю администратора).
 */

import { api } from '../api.js';
import { escapeHtml, formatApiError } from '../ui.js';
import { icon } from '../icons.js';

/**
 * Монтирует экран авторизации в указанный контейнер.
 * @param {HTMLElement} container
 * @param {{ onSuccess?: (res: any) => void }} [options]
 * @returns {{ unmount: () => void }}
 */
export function mountLogin(container, { onSuccess } = {}) {
  if (!container) {
    return { unmount() {} };
  }

  let unmounted = false;
  let submitting = false;
  let passwordVisible = false;

  const cardHtml = `
    <div class="login-card">
      <div class="login-logo">
        <span class="brand-mark" aria-hidden="true">${icon('shield')}</span>
        <h1 class="login-title">MyNet</h1>
        <p class="login-subtitle">Управление маршрутизацией AmneziaWG</p>
      </div>

      <form class="login-form" data-login-form novalidate>
        <div class="form-group">
          <label class="form-label" for="login-password">Пароль администратора</label>
          <div class="password-field">
            <input
              id="login-password"
              name="password"
              type="password"
              class="form-input"
              placeholder="Введите пароль"
              autocomplete="current-password"
              autofocus
              required
            >
            <button
              type="button"
              class="password-toggle-btn"
              data-toggle-password
              aria-label="Показать пароль"
              aria-pressed="false"
              title="Показать пароль"
            >
              ${icon('eye')}
            </button>
          </div>
        </div>

        <div class="alert-banner alert-banner-danger mb-3 hidden" data-login-error role="alert"></div>

        <button type="submit" class="btn btn-primary btn-lg w-full" data-login-submit>
          <span>Войти</span>
        </button>
      </form>

      <p class="form-hint mt-4 text-center">
        Доступ открыт только внутри VPN-сети. Начальный пароль хранится на сервере в
        <span class="mono">.admin_initial_password</span>
      </p>
    </div>
  `;

  if (container.classList.contains('login-screen')) {
    container.innerHTML = cardHtml;
  } else {
    container.innerHTML = `<div class="login-screen">${cardHtml}</div>`;
  }

  const formEl = /** @type {HTMLFormElement | null} */ (
    container.querySelector('[data-login-form]')
  );
  const passwordInput = /** @type {HTMLInputElement | null} */ (
    container.querySelector('#login-password')
  );
  const toggleBtn = /** @type {HTMLButtonElement | null} */ (
    container.querySelector('[data-toggle-password]')
  );
  const errorEl = /** @type {HTMLElement | null} */ (
    container.querySelector('[data-login-error]')
  );
  const submitBtn = /** @type {HTMLButtonElement | null} */ (
    container.querySelector('[data-login-submit]')
  );

  function showError(message) {
    if (!errorEl) {
      return;
    }
    errorEl.innerHTML = `${icon('alert')}<span>${escapeHtml(message)}</span>`;
    errorEl.classList.remove('hidden');
  }

  function clearError() {
    if (!errorEl) {
      return;
    }
    errorEl.textContent = '';
    errorEl.classList.add('hidden');
  }

  function setSubmitting(isLoading) {
    submitting = isLoading;
    if (passwordInput) {
      passwordInput.disabled = isLoading;
    }
    if (toggleBtn) {
      toggleBtn.disabled = isLoading;
    }
    if (submitBtn) {
      submitBtn.disabled = isLoading;
      submitBtn.innerHTML = isLoading
        ? '<span class="spinner" aria-hidden="true"></span><span>Вход…</span>'
        : '<span>Войти</span>';
    }
  }

  function handleTogglePassword() {
    if (!passwordInput || !toggleBtn || submitting) {
      return;
    }
    passwordVisible = !passwordVisible;
    passwordInput.type = passwordVisible ? 'text' : 'password';
    toggleBtn.innerHTML = icon(passwordVisible ? 'eyeOff' : 'eye');
    const label = passwordVisible ? 'Скрыть пароль' : 'Показать пароль';
    toggleBtn.setAttribute('aria-label', label);
    toggleBtn.setAttribute('title', label);
    toggleBtn.setAttribute('aria-pressed', passwordVisible ? 'true' : 'false');
    passwordInput.focus();
  }

  function handlePasswordInput() {
    if (errorEl && !errorEl.classList.contains('hidden')) {
      clearError();
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    if (submitting || unmounted || !passwordInput) {
      return;
    }

    const password = passwordInput.value;
    if (!password) {
      showError('Введите пароль администратора.');
      passwordInput.focus();
      return;
    }

    clearError();
    setSubmitting(true);

    try {
      const res = await api.login(password);
      if (unmounted) {
        return;
      }
      passwordInput.value = '';
      setSubmitting(false);
      if (typeof onSuccess === 'function') {
        onSuccess(res);
      }
    } catch (err) {
      if (unmounted) {
        return;
      }
      setSubmitting(false);
      showError(formatApiError(err));
      passwordInput.focus();
      passwordInput.select();
    }
  }

  if (toggleBtn) {
    toggleBtn.addEventListener('click', handleTogglePassword);
  }
  if (passwordInput) {
    passwordInput.addEventListener('input', handlePasswordInput);
  }
  if (formEl) {
    formEl.addEventListener('submit', handleSubmit);
  }

  window.requestAnimationFrame(() => {
    if (!unmounted && passwordInput) {
      passwordInput.focus();
    }
  });

  return {
    unmount() {
      unmounted = true;
      if (toggleBtn) {
        toggleBtn.removeEventListener('click', handleTogglePassword);
      }
      if (passwordInput) {
        passwordInput.removeEventListener('input', handlePasswordInput);
      }
      if (formEl) {
        formEl.removeEventListener('submit', handleSubmit);
      }
      container.innerHTML = '';
    },
  };
}
