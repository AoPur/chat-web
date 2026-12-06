/* Mini OJ static-demo account helpers. This is not a substitute for server authentication. */
(function () {
    'use strict';

    const USERS_KEY = 'miniOJUsers';
    const SESSION_KEY = 'miniOJCurrentUser';

    function readUsers() {
        try {
            const users = JSON.parse(localStorage.getItem(USERS_KEY) || '{}');
            return users && typeof users === 'object' && !Array.isArray(users) ? users : {};
        } catch (_) {
            return {};
        }
    }

    function currentUser() {
        return sessionStorage.getItem(SESSION_KEY);
    }

    function showMessage(text, isError) {
        const message = document.getElementById('auth-message');
        if (message) {
            message.textContent = text;
            message.style.color = isError ? '#ff8b8b' : '#9be09b';
        }
    }

    function setLoggedIn(username) {
        sessionStorage.setItem(SESSION_KEY, username);
        window.location.href = 'index.html';
    }

    function toHex(bytes) {
        return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
    }

    async function hashPassword(password, salt) {
        if (!window.crypto || !window.crypto.subtle || !window.crypto.getRandomValues) {
            throw new Error('当前环境不支持安全摘要，请使用 HTTPS 或 localhost 打开此网页。');
        }
        const data = new TextEncoder().encode(salt + password);
        return toHex(await window.crypto.subtle.digest('SHA-256', data));
    }

    function makeSalt() {
        const bytes = new Uint8Array(16);
        window.crypto.getRandomValues(bytes);
        return toHex(bytes);
    }

    function setupAccountLink() {
        const link = document.querySelector('[data-auth-link]');
        const username = currentUser();
        if (!link || !username) return;
        link.textContent = username + '（退出）';
        link.href = '#logout';
        link.setAttribute('aria-label', '当前用户 ' + username + '，点击退出登录');
        link.addEventListener('click', function (event) {
            event.preventDefault();
            sessionStorage.removeItem(SESSION_KEY);
            window.location.reload();
        });
    }

    function setupAuthForms() {
        const loginForm = document.getElementById('login-panel');
        const registerForm = document.getElementById('register-panel');
        if (!loginForm || !registerForm) return;

        const loginTab = document.getElementById('login-tab');
        const registerTab = document.getElementById('register-tab');
        function selectTab(isRegister) {
            loginForm.hidden = isRegister;
            registerForm.hidden = !isRegister;
            loginTab.setAttribute('aria-selected', String(!isRegister));
            registerTab.setAttribute('aria-selected', String(isRegister));
            showMessage('', false);
        }
        loginTab.addEventListener('click', function () { selectTab(false); });
        registerTab.addEventListener('click', function () { selectTab(true); });

        loginForm.addEventListener('submit', async function (event) {
            event.preventDefault();
            const username = loginForm.elements.username.value.trim();
            const password = loginForm.elements.password.value;
            const user = readUsers()[username.toLowerCase()];
            if (!user) {
                showMessage('用户名或密码不正确。', true);
                return;
            }
            try {
                const hash = await hashPassword(password, user.salt);
                if (hash !== user.passwordHash) {
                    showMessage('用户名或密码不正确。', true);
                    return;
                }
                setLoggedIn(user.username);
            } catch (error) {
                showMessage(error.message, true);
            }
        });

        registerForm.addEventListener('submit', async function (event) {
            event.preventDefault();
            const username = registerForm.elements.username.value.trim();
            const password = registerForm.elements.password.value;
            const confirmation = registerForm.elements.confirmPassword.value;
            if (username.length < 2 || username.length > 20) {
                showMessage('用户名长度必须为 2–20 个字符。', true);
                return;
            }
            if (password.length < 6) {
                showMessage('密码至少需要 6 位。', true);
                return;
            }
            if (password !== confirmation) {
                showMessage('两次输入的密码不一致。', true);
                return;
            }
            const users = readUsers();
            const key = username.toLowerCase();
            if (users[key]) {
                showMessage('该用户名已经注册，请直接登录。', true);
                return;
            }
            try {
                const salt = makeSalt();
                users[key] = { username: username, salt: salt, passwordHash: await hashPassword(password, salt) };
                localStorage.setItem(USERS_KEY, JSON.stringify(users));
                setLoggedIn(username);
            } catch (error) {
                showMessage(error.message || '注册失败，请重试。', true);
            }
        });

        const params = new URLSearchParams(window.location.search);
        if (params.get('mode') === 'register') selectTab(true);
    }

    setupAccountLink();
    setupAuthForms();
})();
