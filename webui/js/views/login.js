/**
 * Экран авторизации и первичной настройки пароля администратора MyNet.
 */

import { api } from '../api.js';
import { escapeHtml, formatApiError } from '../ui.js';
import { icon } from '../icons.js';

const MIN_PASSWORD_LENGTH = 4;

/**
 * Монтирует экран авторизации или первичной настройки в указанный контейнер.
 * @param {HTMLElement} container
 * @param {{ onSuccess?: (res: any) => void, mode?: 'login' | 'setup' }} [options]
 * @returns {{ unmount: () => void }}
 */
export function mountLogin(container, { onSuccess, mode = 'login' } = {}) {
  if (!container) {
    return { unmount() {} };
  }

  let unmounted = false;
  let submitting = false;
  /** @type {'login' | 'setup'} */
  let currentMode = mode === 'setup' ? 'setup' : 'login';
  /** @type {Array<() => void>} */
  let cleanupFns = [];

  function clearListeners() {
    for (const fn of cleanupFns) {
      try {
        fn();
      } catch (_err) {
        // Игнорируем ошибку снятия слушателя
      }
    }
    cleanupFns = [];
  }

  /**
   * @param {EventTarget | null} target
   * @param {string} eventName
   * @param {EventListenerOrEventListenerObject} handler
   */
  function listen(target, eventName, handler) {
    if (!target) {
      return;
    }
    target.addEventListener(eventName, handler);
    cleanupFns.push(() => {
      target.removeEventListener(eventName, handler);
    });
  }

  /**
   * Возвращает HTML карточки формы в зависимости от режима ('setup' | 'login').
   * @param {'login' | 'setup'} viewMode
   * @returns {string}
   */
  function buildCardHtml(viewMode) {
    if (viewMode === 'setup') {
      return `
        <div class="login-card">
          <div class="login-logo">
            <span class="brand-mark" aria-hidden="true">${icon('shield')}</span>
            <h1 class="login-title">Первичная настройка</h1>
            <p class="login-subtitle">Задайте пароль администратора для защиты Web-UI MyNet</p>
          </div>

          <form class="login-form" data-login-form novalidate>
            <div class="form-group">
              <label class="form-label" for="login-password">Новый пароль</label>
              <div class="password-field">
                <input
                  id="login-password"
                  name="password"
                  type="password"
                  class="form-input"
                  placeholder="Минимум 4 символа"
                  autocomplete="new-password"
                  autofocus
                  required
                >
                <button
                  type="button"
                  class="password-toggle-btn"
                  data-toggle-password="password"
                  aria-label="Показать пароль"
                  aria-pressed="false"
                  title="Показать пароль"
                >
                  ${icon('eye')}
                </button>
              </div>
            </div>

            <div class="form-group">
              <label class="form-label" for="login-password-confirm">Подтвердите пароль</label>
              <div class="password-field">
                <input
                  id="login-password-confirm"
                  name="password_confirm"
                  type="password"
                  class="form-input"
                  placeholder="Повторите пароль"
                  autocomplete="new-password"
                  required
                >
                <button
                  type="button"
                  class="password-toggle-btn"
                  data-toggle-password="confirm"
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
              <span>Сохранить пароль и войти</span>
            </button>
          </form>

          <p class="form-hint mt-4 text-center">
            Доступ открыт только внутри VPN-сети. Вы сможете изменить пароль позже в разделе «Диагностика и настройки».
          </p>
        </div>
      `;
    }

    return `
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
                data-toggle-password="password"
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
          Доступ открыт только внутри VPN-сети. Сбросить забытый пароль можно на сервере командой
          <span class="mono">bash setup-webui.sh --pass</span>
        </p>
      </div>
    `;
  }

  /**
   * Отрисовывает карточку для текущего режима и привязывает обработчики.
   * @param {{ message: string, variant?: 'danger' | 'info' } | null} [initialBanner=null]
   */
  function render(initialBanner = null) {
    if (unmounted) {
      return;
    }

    clearListeners();
    submitting = false;

    const isSetup = currentMode === 'setup';
    document.title = isSetup ? 'Первичная настройка — MyNet' : 'Вход — MyNet';

    const cardHtml = buildCardHtml(currentMode);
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
    const confirmInput = /** @type {HTMLInputElement | null} */ (
      container.querySelector('#login-password-confirm')
    );
    const togglePasswordBtn = /** @type {HTMLButtonElement | null} */ (
      container.querySelector('[data-toggle-password="password"]')
    );
    const toggleConfirmBtn = /** @type {HTMLButtonElement | null} */ (
      container.querySelector('[data-toggle-password="confirm"]')
    );
    const errorEl = /** @type {HTMLElement | null} */ (
      container.querySelector('[data-login-error]')
    );
    const submitBtn = /** @type {HTMLButtonElement | null} */ (
      container.querySelector('[data-login-submit]')
    );

    /**
     * @param {string} message
     * @param {'danger' | 'info'} [variant='danger']
     */
    function showBanner(message, variant = 'danger') {
      if (!errorEl) {
        return;
      }
      const isInfo = variant === 'info';
      errorEl.classList.remove('alert-banner-danger', 'alert-banner-info');
      errorEl.classList.add(isInfo ? 'alert-banner-info' : 'alert-banner-danger');
      errorEl.setAttribute('role', isInfo ? 'status' : 'alert');
      errorEl.innerHTML = `${icon(isInfo ? 'info' : 'alert')}<span>${escapeHtml(message)}</span>`;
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
      if (confirmInput) {
        confirmInput.disabled = isLoading;
      }
      if (togglePasswordBtn) {
        togglePasswordBtn.disabled = isLoading;
      }
      if (toggleConfirmBtn) {
        toggleConfirmBtn.disabled = isLoading;
      }
      if (submitBtn) {
        submitBtn.disabled = isLoading;
        if (isSetup) {
          submitBtn.innerHTML = isLoading
            ? '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>'
            : '<span>Сохранить пароль и войти</span>';
        } else {
          submitBtn.innerHTML = isLoading
            ? '<span class="spinner" aria-hidden="true"></span><span>Вход…</span>'
            : '<span>Войти</span>';
        }
      }
    }

    /**
     * Привязывает кнопку показать/скрыть к конкретному полю пароля.
     * @param {HTMLInputElement | null} inputEl
     * @param {HTMLButtonElement | null} btnEl
     */
    function bindPasswordToggle(inputEl, btnEl) {
      if (!inputEl || !btnEl) {
        return;
      }
      let visible = false;
      listen(btnEl, 'click', () => {
        if (submitting) {
          return;
        }
        visible = !visible;
        inputEl.type = visible ? 'text' : 'password';
        btnEl.innerHTML = icon(visible ? 'eyeOff' : 'eye');
        const label = visible ? 'Скрыть пароль' : 'Показать пароль';
        btnEl.setAttribute('aria-label', label);
        btnEl.setAttribute('title', label);
        btnEl.setAttribute('aria-pressed', visible ? 'true' : 'false');
        inputEl.focus();
      });
    }

    function handleFieldInput() {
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

      if (isSetup) {
        const confirm = confirmInput ? confirmInput.value : '';
        if (!password) {
          showBanner('Введите новый пароль администратора.');
          passwordInput.focus();
          return;
        }
        if (password.length < MIN_PASSWORD_LENGTH) {
          showBanner('Пароль должен содержать не менее 4 символов.');
          passwordInput.focus();
          return;
        }
        if (password !== confirm) {
          showBanner('Пароли не совпадают.');
          if (confirmInput) {
            confirmInput.focus();
            confirmInput.select();
          }
          return;
        }

        clearError();
        setSubmitting(true);

        try {
          const res = await api.setupPassword(password);
          if (unmounted) {
            return;
          }
          passwordInput.value = '';
          if (confirmInput) {
            confirmInput.value = '';
          }
          setSubmitting(false);
          if (typeof onSuccess === 'function') {
            onSuccess(res);
          }
        } catch (err) {
          if (unmounted) {
            return;
          }
          setSubmitting(false);
          if (err?.status === 409 || err?.code === 'PASSWORD_ALREADY_CONFIGURED') {
            currentMode = 'login';
            render({
              message: 'Пароль администратора уже задан. Введите его для входа.',
              variant: 'info',
            });
            return;
          }
          showBanner(formatApiError(err));
          passwordInput.focus();
        }
        return;
      }

      if (!password) {
        showBanner('Введите пароль администратора.');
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
        if (err?.code === 'PASSWORD_NOT_CONFIGURED') {
          currentMode = 'setup';
          render({
            message: 'Пароль ещё не задан. Придумайте пароль администратора.',
            variant: 'info',
          });
          return;
        }
        showBanner(formatApiError(err));
        passwordInput.focus();
        passwordInput.select();
      }
    }

    bindPasswordToggle(passwordInput, togglePasswordBtn);
    bindPasswordToggle(confirmInput, toggleConfirmBtn);
    listen(passwordInput, 'input', handleFieldInput);
    listen(confirmInput, 'input', handleFieldInput);
    listen(formEl, 'submit', handleSubmit);

    if (initialBanner && initialBanner.message) {
      showBanner(initialBanner.message, initialBanner.variant || 'info');
    }

    window.requestAnimationFrame(() => {
      if (!unmounted && passwordInput && passwordInput.isConnected) {
        passwordInput.focus();
      }
    });
  }

  render();

  return {
    unmount() {
      unmounted = true;
      clearListeners();
      container.innerHTML = '';
    },
  };
}
