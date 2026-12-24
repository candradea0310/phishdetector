// Carga Python en el navegador y ejecuta el mismo código que usa la consola.
// Lo que escribe la persona se pinta con textContent, nunca como HTML.
{
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...children) => {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...children);
    return node;
  };

  const PYTHON_FILES = ['__init__', 'data', 'scoring', 'url_analyzer', 'email_analyzer'];
  const EXAMPLES = [
    ['PayPal falso', 'https://www.paypal.com.verify-account.xyz/login/update'],
    ['Letra cambiada', 'https://interbanc.pe'],
    ['SMS del banco', 'BCP: su tarjeta fue bloqueada. Verifique sus datos en https://viabcp-seguro.com/verificar'],
    ['Enlace real', 'https://www.viabcp.com/'],
  ];
  const SAMPLE_EMAIL = '../samples/phishing_paypal.eml';

  const LOOKUPS = [
    ['Ver en VirusTotal', 'https://www.virustotal.com/gui/domain/'],
    ['Ver en urlscan.io', 'https://urlscan.io/domain/'],
  ];

  const LEVELS = {
    BAJO: { label: 'Sin señales conocidas', title: 'Aun así, compruébalo', tips: ['Un puntaje bajo no prueba que sea seguro.', 'Para entrar en tu cuenta, escribe tú la dirección o usa la app.', 'Nunca compartas códigos que te lleguen por SMS.'] },
    MEDIO: { label: 'Huele raro', title: 'Comprueba antes de tocar nada', tips: ['No abras el enlace. Entra por la app oficial.', 'Si dice ser alguien que conoces, llámale al número de siempre.', 'Pregunta a otra persona: contarlo ayuda a ver la trampa.'] },
    ALTO: { label: 'Tiene pinta de anzuelo', title: 'No piques: haz esto', tips: ['No abras el enlace, no respondas y no pagues.', 'Bloquea y denuncia el contacto desde la propia app.', 'Si ya diste datos, cambia tu contraseña y llama a tu banco al número de tu tarjeta.'] },
  };

  let bridge = null;
  let failed = false;

  function showStatus(label, detail = '') {
    $('level').textContent = label;
    $('score').textContent = detail;
    $('scene').style.setProperty('--sink', 0);
    $('results').hidden = $('advice-box').hidden = true;
  }

  function showLoading() {
    if (failed) showStatus('No se pudo cargar', 'Revisa tu conexión y recarga la página');
    else showStatus('Preparando el detector', 'La primera vez puede tardar unos segundos');
    $('note').textContent = failed
      ? 'El detector no se pudo descargar. Revisa tu conexión o el bloqueador de anuncios y recarga la página.'
      : 'Preparando el detector. Tu enlace se analizará en cuanto termine.';
  }

  function showReport(report) {
    const level = LEVELS[report.level];
    $('scene').style.setProperty('--sink', report.score);
    $('level').textContent = report.level === 'BAJO' && report.findings.some((f) => f.points > 0) ? 'Pocas señales' : level.label;
    $('score').textContent = `Riesgo ${report.level}: ${report.score} de 100`;
    $('results').hidden = $('advice-box').hidden = false;

    $('links-section').hidden = !report.links.length;
    $('links').replaceChildren(...report.links.map((l) => el('div', { className: 'url' },
      l.before, l.domain ? el('b', { className: l.score < 25 ? 'ok' : '', textContent: l.domain }) : '', l.after,
      report.links.length > 1 || l.official
        ? el('span', { className: 'official', textContent: [report.links.length > 1 && `Puntaje ${l.score} de 100.`, l.official && 'Es un dominio oficial de la lista.'].filter(Boolean).join(' ') })
        : '')));

    const count = report.findings.length;
    $('signals-title').textContent = !count ? 'No encontramos indicadores'
      : (count === 1 ? 'Un indicador' : `${count} indicadores`) + (report.links.length > 1 ? ' en el enlace de más riesgo' : '');
    $('signals').replaceChildren(...report.findings.map((f) => {
      const fill = el('i');
      fill.style.setProperty('--w', `${Math.min(100, Math.max(0, f.points) * 2)}%`);
      return el('li', {},
        el('h3', {}, f.title, el('span', { textContent: `${f.points > 0 ? '+' : ''}${f.points}` })),
        el('div', { className: 'bar', ariaHidden: 'true' }, fill),
        el('p', { textContent: f.explanation }));
    }));

    $('passed-section').hidden = !report.passed.length;
    $('passed').replaceChildren(...report.passed.map((t) => el('li', { textContent: t })));
    $('lookup-section').hidden = !report.host;
    $('lookup').replaceChildren(...LOOKUPS.map(([name, url]) =>
      el('a', { className: 'button', href: url + encodeURIComponent(report.host), target: '_blank', rel: 'noopener noreferrer', textContent: name })));

    $('advice-title').textContent = level.title;
    $('advice').replaceChildren(...level.tips.map((t) => el('li', { textContent: t })));
  }

  function analyzeMessage() {
    const text = $('message').value;
    for (const b of $('examples').children) b.ariaPressed = String(b.dataset.text === text);
    $('note').textContent = '';
    if (!bridge) return showLoading();
    if (!text.trim()) return showStatus('Esperando que pique', 'Pega un enlace o abre un correo');
    const report = JSON.parse(bridge.analyze_text(text));
    if (report) showReport(report);
    else showStatus('No hay enlaces', 'Pega algo como ejemplo.com o https://ejemplo.com');
  }

  function analyzeEmail(bytes, name) {
    if (!bridge) return;
    $('message').value = '';
    analyzeMessage();
    try {
      pyodide.FS.writeFile('/tmp/correo.eml', bytes);
      showReport(JSON.parse(bridge.analyze_eml('/tmp/correo.eml')));
      $('note').textContent = `Correo analizado: ${name}`;
    } catch (error) {
      console.error(error);
      showStatus('No pudimos leer el correo', 'Comprueba que sea un archivo .eml');
    } finally {
      pyodide.FS.analyzePath('/tmp/correo.eml').exists && pyodide.FS.unlink('/tmp/correo.eml');
    }
  }

  async function fetchFile(path) {
    const response = await fetch(path);
    if (!response.ok) throw new Error(`${path}: ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
  }

  let pyodide;
  async function start() {
    pyodide = await loadPyodide();
    pyodide.FS.mkdirTree('/app/phishdetector');
    await Promise.all([
      ...PYTHON_FILES.map(async (f) => pyodide.FS.writeFile(`/app/phishdetector/${f}.py`, await fetchFile(`../phishdetector/${f}.py`))),
      fetchFile('puente.py').then((code) => pyodide.FS.writeFile('/app/puente.py', code)),
    ]);
    pyodide.runPython('import sys; sys.path.insert(0, "/app")');
    bridge = pyodide.pyimport('puente');
    $('email-example').disabled = $('file').disabled = false;
    analyzeMessage();
  }

  for (const [name, text] of EXAMPLES) {
    const button = el('button', { type: 'button', textContent: name, onclick: () => { $('message').value = text; analyzeMessage(); } });
    button.dataset.text = text;
    $('examples').append(button);
  }
  $('message').addEventListener('input', analyzeMessage);
  $('email-example').addEventListener('click', async () => {
    try {
      analyzeEmail(await fetchFile(SAMPLE_EMAIL), 'phishing_paypal.eml (ejemplo)');
    } catch (error) {
      console.error(error);
      showStatus('No se pudo cargar el ejemplo');
    }
  });
  $('file').addEventListener('change', async () => {
    const file = $('file').files[0];
    if (file) analyzeEmail(new Uint8Array(await file.arrayBuffer()), file.name);
    $('file').value = '';
  });

  if (!$('message').value) $('message').value = EXAMPLES[0][1];
  showLoading();
  start().catch((error) => {
    console.error(error);
    failed = true;
    showLoading();
  });
}
