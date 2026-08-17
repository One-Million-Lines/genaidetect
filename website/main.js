/*
  genaidetect marketing website scripts
  Handles mobile navigation, waitlist validation, and accessible FAQ behavior.
*/
(() => {
  const navToggle = document.querySelector('.nav-toggle');
  const navMenu = document.querySelector('#nav-menu');

  if (navToggle && navMenu) {
    navToggle.addEventListener('click', () => {
      const isOpen = navMenu.classList.toggle('is-open');
      navToggle.setAttribute('aria-expanded', String(isOpen));
    });

    navMenu.addEventListener('click', (event) => {
      if (event.target instanceof HTMLAnchorElement) {
        navMenu.classList.remove('is-open');
        navToggle.setAttribute('aria-expanded', 'false');
      }
    });
  }

  const form = document.querySelector('#waitlist-form');
  const emailInput = document.querySelector('#email');
  const message = document.querySelector('#form-message');
  const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/i;

  if (form && emailInput && message) {
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      const email = emailInput.value.trim();
      message.className = 'form-message';

      if (!email) {
        message.textContent = 'Enter your email to join the waitlist.';
        message.classList.add('error');
        emailInput.setAttribute('aria-invalid', 'true');
        emailInput.focus();
        return;
      }

      if (!emailPattern.test(email)) {
        message.textContent = 'Please enter a valid email address.';
        message.classList.add('error');
        emailInput.setAttribute('aria-invalid', 'true');
        emailInput.focus();
        return;
      }

      // Plug a real endpoint here (for example Formspree or your API) with fetch().
      emailInput.setAttribute('aria-invalid', 'false');
      message.textContent = 'Thanks — you are on the waitlist. We will email you when the API is live.';
      message.classList.add('success');
      form.reset();
    });
  }

  document.querySelectorAll('.faq-list details').forEach((item) => {
    item.addEventListener('toggle', () => {
      if (!item.open) return;
      document.querySelectorAll('.faq-list details[open]').forEach((other) => {
        if (other !== item) other.removeAttribute('open');
      });
    });
  });
})();
