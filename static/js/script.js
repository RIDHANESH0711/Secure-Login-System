document.addEventListener('click', function (event) {
  const button = event.target.closest('[data-toggle]');
  if (!button) return;
  const input = document.getElementById(button.dataset.toggle);
  if (!input) return;
  const reveal = input.type === 'password';
  input.type = reveal ? 'text' : 'password';
  button.textContent = reveal ? 'HIDE' : 'SHOW';
  button.setAttribute('aria-label', reveal ? 'Hide password' : 'Show password');
});
