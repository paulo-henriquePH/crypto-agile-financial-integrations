const printPdf = new URLSearchParams(window.location.search).has('print-pdf');

if (printPdf) {
  Reveal.on('pdf-ready', () => {
    Reveal.getSlides().forEach(slide => {
      slide.removeAttribute('hidden');
      slide.removeAttribute('aria-hidden');
    });
  });
}

Reveal.initialize({
  width: 1440,
  height: 810,
  margin: printPdf ? 0 : 0.04,
  center: false,
  hash: true,
  slideNumber: 'c/t',
  transition: 'none',
  backgroundTransition: 'none',
  pdfPageHeightOffset: 0,
  showNotes: false,
  plugins: [RevealNotes]
});
