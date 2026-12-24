const sliders = [...document.querySelectorAll('input[type=range]')];
function render() {
  let score = 0;
  for (const slider of sliders) {
    const n = Number(slider.value);
    slider.previousElementSibling.textContent = n;
    score = Math.max(0, score + (n >= 5 ? 25 : n === 0 ? -5 : 0));
  }
  document.querySelector('output').textContent = score + ' / 100';
}
for (const slider of sliders) slider.addEventListener('input', render);
for (const button of document.querySelectorAll('button[data-values]')) {
  button.addEventListener('click', () => {
    const values = button.dataset.values.split(',');
    sliders.forEach((slider, i) => { slider.value = values[i]; });
    render();
  });
}
render();
