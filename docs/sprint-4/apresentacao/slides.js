const printPdf = new URLSearchParams(window.location.search).has('print-pdf');

if (printPdf) {
  // Cite a published source revision, not the presenter's local server.
  const published = 'https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/85c67cb61f9da57167e4c5e62afbded9da4cedc2/docs/sprint-4/apresentacao/';
  document.querySelectorAll('.sources a').forEach(link => {
    if (link.hasAttribute('data-local-only')) {
      // The closing record is versioned locally but not in that published revision.
      link.removeAttribute('href');
    } else {
      link.href = new URL(link.getAttribute('href'), published).href;
    }
  });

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
