<?php
// No início do process-form.php, logo após <?php
ini_set('display_errors', 0); // Não mostrar erros como HTML
error_reporting(E_ALL);

// Função para retornar sempre JSON em caso de erro fatal
function handleFatalError()
{
    $error = error_get_last();
    if ($error && $error['type'] === E_ERROR) {
        header('Content-Type: application/json');
        echo json_encode([
            'success' => false,
            'message' => 'Erro interno do servidor',
            'debug' => $error['message'] // Remover em produção
        ]);
    }
}
register_shutdown_function('handleFatalError');

// Carregar variáveis de ambiente
function loadEnv($path)
{
    if (!file_exists($path)) {
        throw new Exception('.env file not found at: ' . $path);
    }

    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach ($lines as $line) {
        if (strpos($line, '=') !== false && $line[0] !== '#') {
            list($name, $value) = explode('=', $line, 2);
            $_ENV[trim($name)] = trim($value);
        }
    }
}

// Carregar .env do diretório pai
loadEnv(__DIR__ . '/../../.env');

// Headers de segurança
header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');

// CORS - só permitir origens autorizadas
$allowed_origins = explode(',', $_ENV['ALLOWED_ORIGINS'] ?? '');
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';

if (in_array($origin, $allowed_origins)) {
    header('Access-Control-Allow-Origin: ' . $origin);
}

header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type');

// Verificar método
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Método não permitido']);
    exit;
}

// Rate limiting básico (opcional)
session_start();
$current_time = time();
$rate_limit_key = 'form_submission_' . md5($_SERVER['REMOTE_ADDR']);

if (isset($_SESSION[$rate_limit_key])) {
    $last_submission = $_SESSION[$rate_limit_key];
    if ($current_time - $last_submission < 30) { // 30 segundos entre submissions
        http_response_code(429);
        echo json_encode(['success' => false, 'message' => 'Aguarde 30 segundos antes de enviar novamente']);
        exit;
    }
}

// Configurações do .env
$recaptcha_secret = $_ENV['RECAPTCHA_SECRET_KEY'] ?? '';
$email_destino = $_ENV['EMAIL_DESTINO'] ?? '';
$min_score = floatval($_ENV['RECAPTCHA_MIN_SCORE'] ?? '0.5');

if (!$recaptcha_secret || !$email_destino) {
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Configuração do servidor incompleta']);
    exit;
}

// Receber dados do formulário
$input = json_decode(file_get_contents('php://input'), true);

if (!$input) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Dados inválidos']);
    exit;
}

// Sanitizar dados
$nome = isset($input['nome']) ? htmlspecialchars(trim($input['nome']), ENT_QUOTES, 'UTF-8') : '';
$email = isset($input['email']) ? trim($input['email']) : '';
$telefone = isset($input['telefone']) ? htmlspecialchars(trim($input['telefone']), ENT_QUOTES, 'UTF-8') : '';
$servico = isset($input['servico']) ? htmlspecialchars(trim($input['servico']), ENT_QUOTES, 'UTF-8') : '';
$data = isset($input['data']) ? trim($input['data']) : '';
$horario = isset($input['horario']) ? htmlspecialchars(trim($input['horario']), ENT_QUOTES, 'UTF-8') : '';
$mensagem = isset($input['mensagem']) ? htmlspecialchars(trim($input['mensagem']), ENT_QUOTES, 'UTF-8') : '';
$observacoes = isset($input['observacoes']) ? htmlspecialchars(trim($input['observacoes']), ENT_QUOTES, 'UTF-8') : '';
$form_type = isset($input['form_type']) ? trim($input['form_type']) : 'contato';
$recaptcha_token = isset($input['recaptcha_token']) ? trim($input['recaptcha_token']) : '';
$consent_marketing = isset($input['consent_marketing']) && $input['consent_marketing'] === true;
$marketing = isset($input['marketing']) && $input['marketing'] === true;

// Validações básicas
if (empty($nome) || empty($email) || empty($telefone)) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Campos obrigatórios não preenchidos']);
    exit;
}

// Validação de email
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Email inválido']);
    exit;
}

// Validação de nome (sem números ou caracteres especiais)
if (!preg_match('/^[a-zA-ZáéíóúàèìòùâêîôûãõçÁÉÍÓÚÀÈÌÒÙÂÊÎÔÛÃÕÇ\s]+$/', $nome)) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Nome deve conter apenas letras e espaços']);
    exit;
}

// Validação de telefone brasileiro
if (!preg_match('/^\(\d{2}\)\s\d{4,5}-\d{4}$/', $telefone)) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Telefone deve estar no formato (XX) XXXX-XXXX']);
    exit;
}

if (empty($recaptcha_token)) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Token de segurança ausente']);
    exit;
}

// Verificar reCAPTCHA v3
function verifyRecaptcha($secret, $token, $remoteip) {
    $url = 'https://www.google.com/recaptcha/api/siteverify';
    $data = [
        'secret' => $secret,
        'response' => $token,
        'remoteip' => $remoteip
    ];

    $context = stream_context_create([
        'http' => [
            'header' => "Content-type: application/x-www-form-urlencoded\r\n",
            'method' => 'POST',
            'content' => http_build_query($data),
            'timeout' => 10
        ]
    ]);

    $response = file_get_contents($url, false, $context);

    if ($response === FALSE) {
        return null;
    }

    return json_decode($response, true);
}

$recaptcha_result = verifyRecaptcha($recaptcha_secret, $recaptcha_token, $_SERVER['REMOTE_ADDR']);

if (!$recaptcha_result) {
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Erro na verificação de segurança']);
    exit;
}

// Verificar se reCAPTCHA passou com score mínimo
if (!$recaptcha_result['success']) {
    error_log('reCAPTCHA failed: ' . json_encode($recaptcha_result));
    http_response_code(400);
    echo json_encode([
        'success' => false,
        'message' => 'Verificação de segurança falhou. Tente novamente.'
    ]);
    exit;
}

// Verificar score (apenas para debugging - remover em produção)
if ($recaptcha_result['score'] < $min_score) {
    error_log('reCAPTCHA score too low: ' . $recaptcha_result['score'] . ' (minimum: ' . $min_score . ')');
    http_response_code(400);
    echo json_encode([
        'success' => false,
        'message' => 'Verificação de segurança falhou. Score muito baixo.'
    ]);
    exit;
}

// Verificar action se disponível
$expected_actions = ['contact_form', 'booking_form'];
if (isset($recaptcha_result['action']) && !in_array($recaptcha_result['action'], $expected_actions)) {
    error_log('reCAPTCHA invalid action: ' . $recaptcha_result['action']);
    http_response_code(400);
    echo json_encode([
        'success' => false,
        'message' => 'Ação inválida na verificação de segurança.'
    ]);
    exit;
}

// Preparar email
$subject = ($form_type === 'agendamento') ? 'Novo Agendamento - Site Flávia Belluci' : 'Novo Contato - Site Flávia Belluci';

$email_body = "=== NOVO " . strtoupper($form_type) . " ===\n\n";
$email_body .= "Nome: " . $nome . "\n";
$email_body .= "Email: " . $email . "\n";
$email_body .= "Telefone: " . $telefone . "\n\n";

if (!empty($servico)) {
    $servicos_map = [
        'relaxante' => 'Massoterapia Relaxante - R$ 120',
        'terapeutica' => 'Massoterapia Terapêutica - R$ 150',
        'aromaterapia' => 'Aromaterapia - R$ 140',
        'pedras' => 'Pedras Quentes - R$ 160',
        'reflexologia' => 'Reflexologia - R$ 100',
        'casais' => 'Massoterapia para Casais - R$ 220'
    ];
    $servico_nome = isset($servicos_map[$servico]) ? $servicos_map[$servico] : $servico;
    $email_body .= "Serviço Desejado: " . $servico_nome . "\n";
}

if (!empty($data)) {
    $data_formatada = DateTime::createFromFormat('Y-m-d', $data);
    if ($data_formatada) {
        $email_body .= "Data Preferida: " . $data_formatada->format('d/m/Y') . "\n";
    }
}

if (!empty($horario)) {
    $email_body .= "Horário Preferido: " . $horario . "\n";
}

if (!empty($mensagem)) {
    $email_body .= "\nMensagem:\n" . $mensagem . "\n";
}

if (!empty($observacoes)) {
    $email_body .= "\nObservações:\n" . $observacoes . "\n";
}

// Informações de consentimento LGPD
$email_body .= "\n" . str_repeat('-', 30) . " LGPD " . str_repeat('-', 30) . "\n";
$marketing_consent = $consent_marketing || $marketing;
$email_body .= "Consentimento para Marketing: " . ($marketing_consent ? "SIM" : "NÃO") . "\n";

$email_body .= "\n" . str_repeat('-', 50) . "\n";
$email_body .= "Informações Técnicas:\n";
$email_body .= "Data/Hora: " . date('d/m/Y H:i:s') . "\n";
$email_body .= "IP: " . $_SERVER['REMOTE_ADDR'] . "\n";
$email_body .= "User Agent: " . ($_SERVER['HTTP_USER_AGENT'] ?? 'N/A') . "\n";
$email_body .= "reCAPTCHA Score: " . $recaptcha_result['score'] . "\n";
$email_body .= "reCAPTCHA Action: " . ($recaptcha_result['action'] ?? 'N/A') . "\n";

// Headers do email
$headers = [
    'From: Site Flávia Belluci <noreply@' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . '>',
    'Reply-To: ' . $nome . ' <' . $email . '>',
    'Content-Type: text/plain; charset=UTF-8',
    'X-Mailer: PHP/' . phpversion(),
    'X-Priority: 3',
    'X-Originating-IP: ' . $_SERVER['REMOTE_ADDR']
];

// Tentar enviar email
$mail_sent = mail($email_destino, $subject, $email_body, implode("\r\n", $headers));

if ($mail_sent) {
    // Definir rate limit para sucesso
    $_SESSION[$rate_limit_key] = $current_time;

    // Log de sucesso
    error_log("Email enviado com sucesso para: " . $email_destino . " de: " . $email . " (Score: " . $recaptcha_result['score'] . ")");

    echo json_encode([
        'success' => true,
        'message' => ($form_type === 'agendamento') ?
            'Agendamento enviado com sucesso! Entraremos em contato em até 24 horas.' :
            'Mensagem enviada com sucesso! Entraremos em contato em breve.'
    ]);
} else {
    // Log de erro
    error_log("Falha ao enviar email para: " . $email_destino . " de: " . $email);

    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Erro ao enviar mensagem. Tente novamente em alguns minutos.']);
}
?>