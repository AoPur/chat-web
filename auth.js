/* Browser UI for the server-backed Mini OJ authentication API. */
(function () {
    'use strict';

    async function api(path, options = {}) {
        const response = await fetch(path, {
            method: options.method || 'GET',
            credentials: 'same-origin',
            headers: options.body ? { 'Content-Type': 'application/json' } : undefined,
            body: options.body ? JSON.stringify(options.body) : undefined
        });
        if (response.status === 204) return null;
        const result = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(result.error || '请求失败，请稍后重试。');
        return result;
    }

    function setMessage(text, isError) {
        const message = document.getElementById('auth-message');
        if (!message) return;
        message.textContent = text;
        message.style.color = isError ? '#ff8b8b' : '#9be09b';
    }

    function selectAuthTab(isRegister) {
        const loginForm = document.getElementById('login-panel');
        const registerForm = document.getElementById('register-panel');
        if (!loginForm || !registerForm) return;
        loginForm.hidden = isRegister;
        registerForm.hidden = !isRegister;
        document.getElementById('login-tab').setAttribute('aria-selected', String(!isRegister));
        document.getElementById('register-tab').setAttribute('aria-selected', String(isRegister));
        setMessage('', false);
    }

    async function setupAccountLink() {
        const link = document.querySelector('[data-auth-link]');
        if (!link) return;
        try {
            const result = await api('/api/auth/me');
            link.textContent = result.user.username + '（退出）';
            link.href = '#logout';
            link.setAttribute('aria-label', '当前用户 ' + result.user.username + '，点击退出登录');
            link.addEventListener('click', async function (event) {
                event.preventDefault();
                link.setAttribute('aria-busy', 'true');
                try {
                    await api('/api/auth/logout', { method: 'POST', body: {} });
                    window.location.reload();
                } catch (error) {
                    link.removeAttribute('aria-busy');
                    window.alert(error.message);
                }
            });
        } catch (_) {
            // A logged-out visitor sees the normal login link.
        }
    }

    function setupAuthForms() {
        const loginForm = document.getElementById('login-panel');
        const registerForm = document.getElementById('register-panel');
        if (!loginForm || !registerForm) return;

        document.getElementById('login-tab').addEventListener('click', () => selectAuthTab(false));
        document.getElementById('register-tab').addEventListener('click', () => selectAuthTab(true));

        loginForm.addEventListener('submit', async function (event) {
            event.preventDefault();
            const submit = loginForm.querySelector('[type="submit"]');
            submit.disabled = true;
            try {
                await api('/api/auth/login', {
                    method: 'POST',
                    body: { username: loginForm.elements.username.value.trim(), password: loginForm.elements.password.value }
                });
                window.location.href = 'index.html';
            } catch (error) {
                setMessage(error.message, true);
            } finally { submit.disabled = false; }
        });

        registerForm.addEventListener('submit', async function (event) {
            event.preventDefault();
            const password = registerForm.elements.password.value;
            if (password !== registerForm.elements.confirmPassword.value) {
                setMessage('两次输入的密码不一致。', true);
                return;
            }
            const submit = registerForm.querySelector('[type="submit"]');
            submit.disabled = true;
            try {
                await api('/api/auth/register', {
                    method: 'POST',
                    body: { username: registerForm.elements.username.value.trim(), password }
                });
                window.location.href = 'index.html';
            } catch (error) {
                setMessage(error.message, true);
            } finally { submit.disabled = false; }
        });

        if (new URLSearchParams(window.location.search).get('mode') === 'register') selectAuthTab(true);
    }

    setupAccountLink();
    setupAuthForms();
})();
