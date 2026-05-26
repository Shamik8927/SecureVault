// ==================== PASSWORD PROTECTED SYSTEM WITH FILE PRESERVATION ====================
// Password reset keeps all files intact - only authentication data changes

const STORAGE_KEY = 'secure_vault_owner_files';
const PASSWORD_KEY = 'vault_user_password_hash';
const SECURITY_QUESTION_KEY = 'vault_security_question';
const SECURITY_ANSWER_KEY = 'vault_security_answer';

// Global state
let isUnlocked = false;
let pendingAction = null;

// File Vault Class
class FileVault {
  constructor() {
    this.loadFiles();
  }

  loadFiles() {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      try {
        this.files = JSON.parse(raw);
      } catch(e) { this.files = []; }
    } else {
      this.files = [];
    }
    this.files.sort((a,b) => (b.dateAdded || 0) - (a.dateAdded || 0));
  }

  persist() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(this.files));
  }

  getAll() {
    return [...this.files];
  }

  async addFile(file) {
    return new Promise((resolve, reject) => {
      const maxSize = 25 * 1024 * 1024;
      if (file.size > maxSize) {
        reject(new Error(`File too large: ${(file.size / (1024*1024)).toFixed(2)}MB. Max 25MB.`));
        return;
      }
      const reader = new FileReader();
      reader.onload = (e) => {
        const base64 = e.target.result;
        const newFileObj = {
          id: Date.now() + '-' + Math.random().toString(36).substr(2, 8),
          name: file.name,
          type: file.type || 'application/octet-stream',
          size: file.size,
          dataBase64: base64,
          lastModified: file.lastModified,
          dateAdded: Date.now()
        };
        this.files.unshift(newFileObj);
        this.persist();
        resolve(newFileObj);
      };
      reader.onerror = () => reject(new Error('Failed to read file'));
      reader.readAsDataURL(file);
    });
  }

  deleteFile(id) {
    this.files = this.files.filter(f => f.id !== id);
    this.persist();
  }

  deleteAll() {
    this.files = [];
    this.persist();
  }

  getFileById(id) {
    return this.files.find(f => f.id === id);
  }

  updateStorageStats() {
    let totalBytes = 0;
    for (const file of this.files) {
      totalBytes += file.size || 0;
    }
    return { count: this.files.length, totalBytes };
  }
}

const vault = new FileVault();

// DOM Elements
const setupPanel = document.getElementById('setupPanel');
const unlockPanel = document.getElementById('unlockPanel');
const recoveryPanel = document.getElementById('recoveryPanel');
const mainContent = document.getElementById('mainContent');
const setupPassword = document.getElementById('setupPassword');
const confirmPassword = document.getElementById('confirmPassword');
const securityQuestion = document.getElementById('securityQuestion');
const securityAnswer = document.getElementById('securityAnswer');
const setupBtn = document.getElementById('setupBtn');
const unlockPassword = document.getElementById('unlockPassword');
const unlockBtn = document.getElementById('unlockBtn');
const forgotPasswordBtn = document.getElementById('forgotPasswordBtn');
const resetVaultBtn = document.getElementById('resetVaultBtn');
const recoverBtn = document.getElementById('recoverBtn');
const backToLoginBtn = document.getElementById('backToLoginBtn');
const recoveryAnswer = document.getElementById('recoveryAnswer');
const recoveryQuestionText = document.getElementById('recoveryQuestionText');
const lockBtn = document.getElementById('lockBtn');
const fileInput = document.getElementById('fileInput');
const dropZone = document.getElementById('dropZone');
const fileGridContainer = document.getElementById('fileGridContainer');
const searchInput = document.getElementById('searchInput');
const statsDisplay = document.getElementById('statsDisplay');
const resultCountSpan = document.getElementById('resultCount');
const refreshBtn = document.getElementById('refreshBtn');

// Password Prompt Modal
const passwordPromptModal = document.getElementById('passwordPromptModal');
const actionPassword = document.getElementById('actionPassword');
const confirmActionBtn = document.getElementById('confirmActionBtn');
const cancelActionBtn = document.getElementById('cancelActionBtn');
const modalClosePrompt = document.querySelector('.modal-close-prompt');
const actionMessage = document.getElementById('actionMessage');

// Preview Modal
const previewModal = document.getElementById('previewModal');
const previewFileName = document.getElementById('previewFileName');
const previewBody = document.getElementById('previewBody');
const modalClose = document.querySelector('.modal-close');

// Helper Functions
function formatBytes(bytes) {
  if (bytes === 0) return '0 Bytes';
  const k = 1024;
  const sizes = ['Bytes', 'KB', 'MB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

function updateStatsUI() {
  if (!isUnlocked) return;
  const { count, totalBytes } = vault.updateStorageStats();
  statsDisplay.innerText = `${count} file${count !== 1 ? 's' : ''} • ${formatBytes(totalBytes)}`;
}

function truncateName(name, len) {
  if (name.length <= len) return name;
  return name.substr(0, len-3) + '...';
}

function getFileIcon(mimeType, fileName) {
  const ext = fileName.split('.').pop().toLowerCase();
  if (['jpg','jpeg','png','gif','svg','webp'].includes(ext)) return '🖼️';
  if (['pdf'].includes(ext)) return '📑';
  if (['doc','docx'].includes(ext)) return '📝';
  if (['txt','md','json','js','css','html','xml'].includes(ext)) return '📄';
  return '📎';
}

function escapeHtml(str) {
  if (!str) return '';
  return str.replace(/[&<>]/g, function(m) {
    if (m === '&') return '&amp;';
    if (m === '<') return '&lt;';
    if (m === '>') return '&gt;';
    return m;
  });
}

function isPreviewable(fileType, fileName) {
  const ext = fileName.split('.').pop().toLowerCase();
  const imageTypes = ['image/jpeg', 'image/png', 'image/gif', 'image/svg+xml', 'image/webp', 'image/bmp'];
  const textExtensions = ['txt', 'md', 'json', 'js', 'css', 'html', 'xml', 'csv', 'log'];
  if (imageTypes.includes(fileType)) return true;
  if (fileType === 'application/pdf') return true;
  if (textExtensions.includes(ext)) return true;
  if (fileType.startsWith('text/')) return true;
  return false;
}

// Password Management - Files are NEVER deleted on password reset
function isVaultSetup() {
  return localStorage.getItem(PASSWORD_KEY) !== null;
}

function savePasswordAndSecurity(password, question, answer) {
  localStorage.setItem(PASSWORD_KEY, btoa(password));
  localStorage.setItem(SECURITY_QUESTION_KEY, question);
  localStorage.setItem(SECURITY_ANSWER_KEY, btoa(answer.toLowerCase().trim()));
}

function verifyPassword(password) {
  const storedHash = localStorage.getItem(PASSWORD_KEY);
  if (!storedHash) return false;
  return btoa(password) === storedHash;
}

// Full reset - deletes EVERYTHING including files
function fullResetVault() {
  if (confirm('⚠️⚠️⚠️ FULL RESET: This will delete ALL your files AND your password. You will lose all documents. Are you absolutely sure?')) {
    localStorage.removeItem(STORAGE_KEY);
    localStorage.removeItem(PASSWORD_KEY);
    localStorage.removeItem(SECURITY_QUESTION_KEY);
    localStorage.removeItem(SECURITY_ANSWER_KEY);
    sessionStorage.removeItem('vault_unlocked');
    isUnlocked = false;
    vault.loadFiles();
    
    showToast('Vault fully reset. All files deleted. Please create a new password.', 'info');
    
    setupPanel.style.display = 'block';
    unlockPanel.style.display = 'none';
    recoveryPanel.style.display = 'none';
    mainContent.style.display = 'none';
    
    setupPassword.value = '';
    confirmPassword.value = '';
    securityAnswer.value = '';
  }
}

// Recovery - resets password but KEEPS files
function recoverAndResetPassword(answer) {
  const storedAnswer = localStorage.getItem(SECURITY_ANSWER_KEY);
  
  if (storedAnswer && btoa(answer.toLowerCase().trim()) === storedAnswer) {
    localStorage.removeItem(PASSWORD_KEY);
    localStorage.removeItem(SECURITY_QUESTION_KEY);
    localStorage.removeItem(SECURITY_ANSWER_KEY);
    sessionStorage.removeItem('vault_unlocked');
    isUnlocked = false;
    
    showToast('✅ Recovery successful! Please create a new password (your files are safe!).', 'success');
    
    setupPanel.style.display = 'block';
    unlockPanel.style.display = 'none';
    recoveryPanel.style.display = 'none';
    mainContent.style.display = 'none';
    
    setupPassword.value = '';
    confirmPassword.value = '';
    securityAnswer.value = '';
    
    return true;
  }
  showToast('❌ Wrong security answer!', 'error');
  return false;
}

// Setup new password with security question (preserves existing files if any)
async function setupNewPassword() {
  const pass = setupPassword.value;
  const confirm = confirmPassword.value;
  const question = securityQuestion.value.trim();
  const answer = securityAnswer.value.trim();
  
  if (!pass || pass.length < 4) {
    showToast('Password must be at least 4 characters', 'error');
    return;
  }
  if (pass !== confirm) {
    showToast('Passwords do not match', 'error');
    return;
  }
  if (!question) {
    showToast('Please enter a security question', 'error');
    return;
  }
  if (!answer) {
    showToast('Please enter an answer to your security question', 'error');
    return;
  }
  
  savePasswordAndSecurity(pass, question, answer);
  sessionStorage.setItem('vault_unlocked', 'true');
  isUnlocked = true;
  
  const fileCount = vault.getAll().length;
  if (fileCount > 0) {
    showToast(`✅ Vault unlocked! ${fileCount} file(s) restored.`, 'success');
  } else {
    showToast('✅ Vault created! You can now upload documents.', 'success');
  }
  
  unlockVaultUI();
}

function unlockVault() {
  const pass = unlockPassword.value;
  if (!pass) {
    showToast('Please enter your password', 'error');
    return;
  }
  if (verifyPassword(pass)) {
    sessionStorage.setItem('vault_unlocked', 'true');
    isUnlocked = true;
    const fileCount = vault.getAll().length;
    showToast(`✅ Vault unlocked! ${fileCount} file(s) available.`, 'success');
    unlockVaultUI();
  } else {
    showToast('❌ Wrong password! Access denied.', 'error');
    unlockPassword.value = '';
  }
}

function unlockVaultUI() {
  setupPanel.style.display = 'none';
  unlockPanel.style.display = 'none';
  recoveryPanel.style.display = 'none';
  mainContent.style.display = 'block';
  renderFiles();
}

function lockVault() {
  isUnlocked = false;
  sessionStorage.removeItem('vault_unlocked');
  showPanelBasedOnState();
  showToast('🔒 Vault locked. Enter your password to access files.', 'info');
}

function showPanelBasedOnState() {
  if (isVaultSetup()) {
    setupPanel.style.display = 'none';
    unlockPanel.style.display = 'block';
    recoveryPanel.style.display = 'none';
    mainContent.style.display = 'none';
  } else {
    setupPanel.style.display = 'block';
    unlockPanel.style.display = 'none';
    recoveryPanel.style.display = 'none';
    mainContent.style.display = 'none';
  }
}

function showRecoveryPanel() {
  const storedQuestion = localStorage.getItem(SECURITY_QUESTION_KEY);
  if (storedQuestion) {
    recoveryQuestionText.innerHTML = `Answer your security question to reset your password (your files will be preserved):<br><strong>${escapeHtml(storedQuestion)}</strong>`;
  } else {
    recoveryQuestionText.innerHTML = 'Answer your security question to reset your password (your files will be preserved).';
  }
  unlockPanel.style.display = 'none';
  recoveryPanel.style.display = 'block';
  recoveryAnswer.value = '';
}

function hideRecoveryPanel() {
  recoveryPanel.style.display = 'none';
  unlockPanel.style.display = 'block';
  recoveryAnswer.value = '';
}

// Password prompt for actions (preview, download, delete only)
function requirePasswordForAction(actionType, fileId = null) {
  pendingAction = { type: actionType, fileId: fileId };
  let message = '';
  switch(actionType) {
    case 'preview': message = 'Enter your password to preview this document:'; break;
    case 'download': message = 'Enter your password to download this document:'; break;
    case 'delete': message = 'Enter your password to delete this document:'; break;
    case 'clearAll': message = 'Enter your password to delete ALL files:'; break;
    default: message = 'Enter your vault password to continue:';
  }
  actionMessage.innerText = message;
  actionPassword.value = '';
  passwordPromptModal.style.display = 'block';
}

function confirmPasswordAction() {
  const enteredPass = actionPassword.value;
  if (!enteredPass) {
    showToast('Please enter your password', 'error');
    return;
  }
  if (verifyPassword(enteredPass)) {
    passwordPromptModal.style.display = 'none';
    if (pendingAction) {
      if (pendingAction.type === 'preview') performPreview(pendingAction.fileId);
      else if (pendingAction.type === 'download') performDownload(pendingAction.fileId);
      else if (pendingAction.type === 'delete') performDelete(pendingAction.fileId);
      else if (pendingAction.type === 'clearAll') performClearAll();
      pendingAction = null;
    }
  } else {
    showToast('❌ Wrong password! Action denied.', 'error');
    actionPassword.value = '';
  }
}

function cancelPasswordAction() {
  passwordPromptModal.style.display = 'none';
  pendingAction = null;
  actionPassword.value = '';
}

// Action performers
function performPreview(fileId) {
  const fileObj = vault.getFileById(fileId);
  if (!fileObj || !fileObj.dataBase64) {
    showToast('Cannot preview: file data missing', 'error');
    return;
  }
  
  previewFileName.innerText = `Preview: ${fileObj.name}`;
  previewBody.innerHTML = '<div class="preview-loading">📄 Loading preview...</div>';
  previewModal.style.display = 'block';
  
  const fileType = fileObj.type;
  const fileName = fileObj.name;
  const dataUrl = fileObj.dataBase64;
  
  setTimeout(() => {
    try {
      if (!isPreviewable(fileType, fileName)) {
        previewBody.innerHTML = `<div class="preview-unsupported">Preview not available for this file type.</div>`;
        return;
      }
      if (fileType.startsWith('image/')) {
        previewBody.innerHTML = `<img src="${dataUrl}" class="preview-image">`;
      } else if (fileType === 'application/pdf') {
        previewBody.innerHTML = `<iframe src="${dataUrl}" class="preview-pdf"></iframe>`;
      } else {
        fetch(dataUrl).then(res => res.text()).then(text => {
          previewBody.innerHTML = `<pre class="preview-text">${escapeHtml(text.slice(0, 10000))}</pre>`;
        }).catch(() => {
          previewBody.innerHTML = `<div class="preview-unsupported">Failed to load text content.</div>`;
        });
      }
    } catch (err) {
      previewBody.innerHTML = `<div class="preview-unsupported">Preview error</div>`;
    }
  }, 50);
}

function performDownload(fileId) {
  const fileObj = vault.getFileById(fileId);
  if (!fileObj || !fileObj.dataBase64) {
    showToast('File data missing!', 'error');
    return;
  }
  const link = document.createElement('a');
  link.href = fileObj.dataBase64;
  link.download = fileObj.name;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  showToast(`Downloading ${fileObj.name}`, 'success');
}

function performDelete(fileId) {
  if (confirm('Are you sure you want to delete this file?')) {
    vault.deleteFile(fileId);
    renderFiles();
    showToast('File deleted successfully', 'success');
  }
}

function performClearAll() {
  if (confirm('⚠️ Delete ALL files? This action cannot be undone.')) {
    vault.deleteAll();
    renderFiles();
    showToast('All files cleared', 'success');
  }
}

// Upload files - NO PASSWORD REQUIRED
async function handleFiles(fileList) {
  if (!isUnlocked) { showToast('Please unlock vault first', 'error'); return; }
  if (!fileList || fileList.length === 0) return;
  
  let successCount = 0;
  let failureCount = 0;
  for (const file of fileList) {
    try { 
      await vault.addFile(file); 
      successCount++; 
    } catch(err) { 
      failureCount++;
      showToast(`⚠️ ${file.name}: ${err.message}`, 'error'); 
    }
  }

  if (successCount > 0) {
    renderFiles();
  }
}

function requestClearAll() {
  if (vault.getAll().length === 0) {
    showToast('No files to clear', 'info');
    return;
  }
  requirePasswordForAction('clearAll');
}

// Wrapper functions for protected actions
function requestPreview(fileId) { requirePasswordForAction('preview', fileId); }
function requestDownload(fileId) { requirePasswordForAction('download', fileId); }
function requestDelete(fileId) { requirePasswordForAction('delete', fileId); }

// Render file grid
function renderFiles() {
  if (!isUnlocked) return;
  const searchTerm = searchInput.value.trim().toLowerCase();
  let files = vault.getAll();
  if (searchTerm) files = files.filter(f => f.name.toLowerCase().includes(searchTerm));
  
  if (files.length === 0) {
    fileGridContainer.innerHTML = `<div class="empty-state">📭 No files found. Upload important documents to get started.</div>`;
    resultCountSpan.innerText = '';
    updateStatsUI();
    return;
  }
  
  resultCountSpan.innerText = `✨ ${files.length} result${files.length !== 1 ? 's' : ''}`;
  const html = files.map(file => {
    const previewable = isPreviewable(file.type, file.name);
    return `
      <div class="file-card">
        <div class="file-icon">${getFileIcon(file.type, file.name)}</div>
        <div class="file-name" title="${escapeHtml(file.name)}">${escapeHtml(truncateName(file.name, 35))}</div>
        <div class="file-meta"><span>${file.type.split('/')[0] || 'file'}</span><span class="file-size">${formatBytes(file.size)}</span></div>
        <div class="card-actions">
          ${previewable ? `<button class="btn-preview" data-id="${file.id}">👁️ Preview</button>` : `<button class="btn-preview" disabled style="opacity:0.6">🚫 Preview</button>`}
          <button class="btn-download" data-id="${file.id}">⬇️ Download</button>
          <button class="btn-delete" data-id="${file.id}">🗑️ Delete</button>
        </div>
        <div style="font-size:0.65rem; color:var(--text-muted);">${new Date(file.dateAdded).toLocaleDateString()}</div>
      </div>
    `;
  }).join('');
  
  fileGridContainer.innerHTML = html;
  updateStatsUI();
  
  document.querySelectorAll('.btn-preview').forEach(btn => {
    if (btn.disabled) return;
    btn.addEventListener('click', (e) => { const id = btn.getAttribute('data-id'); requestPreview(id); });
  });
  document.querySelectorAll('.btn-download').forEach(btn => {
    btn.addEventListener('click', (e) => { const id = btn.getAttribute('data-id'); requestDownload(id); });
  });
  document.querySelectorAll('.btn-delete').forEach(btn => {
    btn.addEventListener('click', (e) => { const id = btn.getAttribute('data-id'); requestDelete(id); });
  });
}

function setupDragAndDrop() {
  dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('drag-over'); });
  dropZone.addEventListener('dragleave', () => { dropZone.classList.remove('drag-over'); });
  dropZone.addEventListener('drop', (e) => { 
    e.preventDefault(); 
    dropZone.classList.remove('drag-over'); 
    if(isUnlocked) handleFiles(e.dataTransfer.files); 
    else showToast('Unlock vault first', 'error'); 
  });
  dropZone.addEventListener('click', (e) => { 
    if (e.target.closest('label')) return;
    if(isUnlocked) fileInput.click(); 
    else showToast('Unlock vault first', 'error'); 
  });
  fileInput.addEventListener('change', (e) => { 
    if(isUnlocked && e.target.files.length) handleFiles(e.target.files); 
    fileInput.value = ''; 
  });
}

// Toast
let toastTimeout;
function showToast(msg, type = 'info') {
  const existing = document.querySelector('.toast-message');
  if(existing) existing.remove();
  const toast = document.createElement('div');
  toast.className = 'toast-message';
  toast.innerText = msg;
  document.body.appendChild(toast);
  clearTimeout(toastTimeout);
  toastTimeout = setTimeout(() => { toast.style.opacity = '0'; setTimeout(() => toast.remove(), 300); }, 2500);
}

// Check session
function checkSession() {
  if (sessionStorage.getItem('vault_unlocked') === 'true' && isVaultSetup()) {
    isUnlocked = true;
    unlockVaultUI();
  } else {
    showPanelBasedOnState();
  }
}

// Event Listeners
setupBtn.addEventListener('click', setupNewPassword);
unlockBtn.addEventListener('click', unlockVault);
forgotPasswordBtn.addEventListener('click', showRecoveryPanel);
backToLoginBtn.addEventListener('click', hideRecoveryPanel);
recoverBtn.addEventListener('click', () => recoverAndResetPassword(recoveryAnswer.value));
resetVaultBtn.addEventListener('click', fullResetVault);
lockBtn.addEventListener('click', lockVault);
refreshBtn.addEventListener('click', () => { if(isUnlocked) renderFiles(); });
confirmActionBtn.addEventListener('click', confirmPasswordAction);
cancelActionBtn.addEventListener('click', cancelPasswordAction);
modalClosePrompt?.addEventListener('click', cancelPasswordAction);
modalClose?.addEventListener('click', () => previewModal.style.display = 'none');
window.addEventListener('click', (e) => { if(e.target === previewModal) previewModal.style.display = 'none'; if(e.target === passwordPromptModal) cancelPasswordAction(); });
searchInput.addEventListener('input', () => { if(isUnlocked) renderFiles(); });
unlockPassword.addEventListener('keypress', (e) => { if(e.key === 'Enter') unlockVault(); });
setupPassword.addEventListener('keypress', (e) => { if(e.key === 'Enter') setupNewPassword(); });

// Initialize
function init() {
  checkSession();
  setupDragAndDrop();
}
init();