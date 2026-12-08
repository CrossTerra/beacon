(() => {
  'use strict';
  const select = document.getElementById('playbook-select');
  const decline = document.getElementById('playbook-decline');
  const error = document.getElementById('playbook-decline-error');
  if (!select || !decline || !error) return;
  // Only the selected draft references cross between the two forms. Source
  // acknowledgements belong to publishing; the public reason belongs to declining.
  decline.addEventListener('formdata', event => {
    for (const value of new FormData(select).getAll('selected')) {
      event.formData.append('selected', value);
    }
  });
  decline.addEventListener('submit', event => {
    if (!new FormData(select).has('selected')) {
      event.preventDefault();
      error.hidden = false;
    }
  });
  decline.hidden = false;
})();
