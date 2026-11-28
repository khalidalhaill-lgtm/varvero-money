'use strict';

const accessForm = document.querySelector('form[action="/money/"]');
if (accessForm && window.fetch) {
  accessForm.addEventListener('submit', async event => {
    event.preventDefault();
    const button = accessForm.querySelector('button[type="submit"]');
    if (button.disabled) return;
    button.disabled = true;
    accessForm.setAttribute('aria-busy', 'true');
    const keyInput = accessForm.elements.key;
    try {
      const response = await fetch(accessForm.action, {
        method: 'POST',
        credentials: 'same-origin',
        body: new URLSearchParams(new FormData(accessForm))
      });
      if (response.ok) {
        window.location.replace('/money/');
        return;
      }
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      const token = page.querySelector('input[name="formToken"]');
      if (token) accessForm.elements.formToken.value = token.value;
      throw new Error(page.getElementById('access-error')?.textContent || 'Please try your access key again.');
    } catch (problem) {
      let message = document.getElementById('access-error');
      if (!message) {
        message = document.createElement('p');
        message.id = 'access-error';
        message.className = 'error';
        message.setAttribute('role', 'alert');
        button.before(message);
      }
      message.textContent = problem instanceof TypeError ? 'Connection interrupted. Please try again.' : problem.message;
      keyInput.setAttribute('aria-describedby', message.id);
      keyInput.focus();
    } finally {
      button.disabled = false;
      accessForm.removeAttribute('aria-busy');
    }
  });
}
