const printPdf = new URLSearchParams(window.location.search).has('print-pdf');

if (printPdf) {
  // Shared PDFs must not take readers back to the presenter's local server.
  const publishedDeck = 'https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/96bf4cce1641d80581bfbb1f657e274d7fde9d7d/docs/sprint-3/apresentacao/';
  document.querySelectorAll('.sources a').forEach(link => {
    link.href = new URL(link.getAttribute('href'), publishedDeck).href;
  });

  // Every page must be exposed to the PDF's accessibility tree.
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
  plugins: [RevealNotes]
});
