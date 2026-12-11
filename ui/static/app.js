// GuardShell 前端交互：危险操作确认弹窗、提示关闭、提交态。
(function () {
  'use strict';

  var dialog = document.getElementById('confirm-dialog');
  var dialogText = document.getElementById('confirm-text');

  function plainConfirm(text) {
    return window.confirm(text);
  }

  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form || form.tagName !== 'FORM') return;

    var message = form.getAttribute('data-confirm');
    if (message && form.dataset.confirmed !== '1') {
      event.preventDefault();
      if (!dialog || typeof dialog.showModal !== 'function') {
        if (plainConfirm(message)) {
          form.dataset.confirmed = '1';
          if (form.requestSubmit) form.requestSubmit();
          else form.submit();
        }
        return;
      }
      dialogText.textContent = message;
      dialog.returnValue = '';
      dialog.addEventListener('close', function onClose() {
        dialog.removeEventListener('close', onClose);
        if (dialog.returnValue === 'ok') {
          form.dataset.confirmed = '1';
          form.classList.add('submitting');
          if (form.requestSubmit) form.requestSubmit();
          else form.submit();
        }
      });
      dialog.showModal();
      return;
    }

    // 正常提交：加一个轻量提交态，避免重复点击。
    if (form.dataset.confirmed === '1' || form.dataset.noLock !== '1') {
      form.classList.add('submitting');
    }
  }, true);

  // 桌面时钟：每分钟刷新一次。
  var clock = document.getElementById('desktop-clock');
  function tick() {
    if (!clock) return;
    var d = new Date();
    var p = function (n) { return (n < 10 ? '0' : '') + n; };
    clock.textContent = d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  if (clock) {
    tick();
    setInterval(tick, 30000);
  }

  document.addEventListener('click', function (event) {
    var btn = event.target.closest ? event.target.closest('.flash-close') : null;
    if (!btn) return;
    var flash = btn.closest('.flash');
    if (flash) {
      flash.style.transition = 'opacity .15s ease';
      flash.style.opacity = '0';
      setTimeout(function () { flash.remove(); }, 160);
    }
  });
})();
