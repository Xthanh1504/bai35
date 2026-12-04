const STORAGE_KEY = "registeredUsers";

const form = document.getElementById("register-form");
const nameInput = document.getElementById("full-name");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");
const agreeCheckbox = document.getElementById("agree-terms");
const togglePwBtn = document.getElementById("toggle-password");

const nameError = document.getElementById("name-error");
const emailError = document.getElementById("email-error");
const passwordError = document.getElementById("password-error");
const termsError = document.getElementById("terms-error");
const successBanner = document.getElementById("success-banner");

const ruleLength = document.getElementById("rule-length");
const ruleUpper = document.getElementById("rule-upper");
const ruleLower = document.getElementById("rule-lower");
const ruleNumber = document.getElementById("rule-number");

const savedUsersList = document.getElementById("saved-users-list");
const emptySavedText = document.getElementById("empty-saved");
const clearStorageBtn = document.getElementById("clear-storage-btn");

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/;

/**
 * Đọc danh sách người dùng từ LocalStorage một cách an toàn.
 */
function getStoredUsers() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

/**
 * Băm mật khẩu bằng SHA-256 (Web Crypto API) kèm salt ngẫu nhiên
 * để KHÔNG lưu mật khẩu dạng văn bản thuần (plaintext) vào LocalStorage.
 */
async function hashPasswordForStorage(password) {
  const saltBytes = new Uint8Array(8);
  if (window.crypto && window.crypto.getRandomValues) {
    window.crypto.getRandomValues(saltBytes);
  }
  const saltHex = Array.from(saltBytes, (b) => b.toString(16).padStart(2, "0")).join("");

  if (window.crypto && window.crypto.subtle) {
    const encoder = new TextEncoder();
    const data = encoder.encode(`${saltHex}:${password}`);
    const digest = await window.crypto.subtle.digest("SHA-256", data);
    const hashHex = Array.from(new Uint8Array(digest), (b) =>
      b.toString(16).padStart(2, "0")
    ).join("");
    return `sha256$${saltHex}$${hashHex}`;
  }

  // Fallback nếu chạy qua giao thức file:// không hỗ trợ crypto.subtle
  return `protected$${saltHex}$length_${password.length}`;
}

function setFieldError(inputEl, errorEl, message) {
  errorEl.textContent = message;
  if (inputEl && inputEl.type !== "checkbox") {
    inputEl.classList.toggle("input-error", Boolean(message));
  }
}

function updatePasswordChecklist(password) {
  ruleLength.classList.toggle("valid", password.length >= 8);
  ruleUpper.classList.toggle("valid", /[A-Z]/.test(password));
  ruleLower.classList.toggle("valid", /[a-z]/.test(password));
  ruleNumber.classList.toggle("valid", /\d/.test(password));
}

function validateForm() {
  const fullName = nameInput.value.trim();
  const email = emailInput.value.trim().toLowerCase();
  const password = passwordInput.value;
  const agreed = agreeCheckbox.checked;

  let firstInvalidField = null;
  let isValid = true;

  // 1. Kiểm tra tên
  if (fullName.length < 2) {
    setFieldError(nameInput, nameError, "Vui lòng nhập họ và tên (ít nhất 2 ký tự).");
    firstInvalidField = firstInvalidField || nameInput;
    isValid = false;
  } else {
    setFieldError(nameInput, nameError, "");
  }

  // 2. Kiểm tra email hợp lệ & trùng lặp
  const existingUsers = getStoredUsers();
  if (!EMAIL_REGEX.test(email)) {
    setFieldError(emailInput, emailError, "Email không đúng định dạng (VD: ten@domain.com).");
    firstInvalidField = firstInvalidField || emailInput;
    isValid = false;
  } else if (existingUsers.some((u) => u.email === email)) {
    setFieldError(emailInput, emailError, "Email này đã được đăng ký trước đó.");
    firstInvalidField = firstInvalidField || emailInput;
    isValid = false;
  } else {
    setFieldError(emailInput, emailError, "");
  }

  // 3. Kiểm tra mật khẩu (>= 8 ký tự, có chữ hoa, chữ thường và số)
  if (!PASSWORD_REGEX.test(password)) {
    setFieldError(
      passwordInput,
      passwordError,
      "Mật khẩu phải có ít nhất 8 ký tự, gồm chữ hoa, chữ thường và số."
    );
    firstInvalidField = firstInvalidField || passwordInput;
    isValid = false;
  } else {
    setFieldError(passwordInput, passwordError, "");
  }

  // 4. Kiểm tra checkbox điều khoản
  if (!agreed) {
    setFieldError(agreeCheckbox, termsError, "Bạn cần đồng ý với điều khoản để tiếp tục.");
    firstInvalidField = firstInvalidField || agreeCheckbox;
    isValid = false;
  } else {
    setFieldError(agreeCheckbox, termsError, "");
  }

  if (firstInvalidField) {
    firstInvalidField.focus();
  }

  return { isValid, fullName, email, password };
}

/**
 * Render danh sách đã lưu bằng createElement + textContent để chống XSS.
 */
function renderSavedUsers() {
  const users = getStoredUsers();
  savedUsersList.replaceChildren();

  const hasUsers = users.length > 0;
  emptySavedText.hidden = hasUsers;
  clearStorageBtn.hidden = !hasUsers;

  const fragment = document.createDocumentFragment();
  users.forEach((user) => {
    const li = document.createElement("li");
    li.className = "saved-item";

    const nameLine = document.createElement("strong");
    nameLine.textContent = `${user.fullName} (${user.email})`;

    const metaLine = document.createElement("span");
    metaLine.className = "saved-meta";
    metaLine.textContent = `Đăng ký lúc: ${user.createdAt} • Mật khẩu: ${user.passwordHash.slice(0, 24)}...`;

    li.append(nameLine, metaLine);
    fragment.appendChild(li);
  });

  savedUsersList.appendChild(fragment);
}

togglePwBtn.addEventListener("click", () => {
  const isHidden = passwordInput.type === "password";
  passwordInput.type = isHidden ? "text" : "password";
  togglePwBtn.textContent = isHidden ? "Ẩn" : "Hiện";
});

passwordInput.addEventListener("input", () => {
  updatePasswordChecklist(passwordInput.value);
  if (passwordError.textContent) {
    setFieldError(passwordInput, passwordError, "");
  }
});

nameInput.addEventListener("input", () => {
  if (nameError.textContent) setFieldError(nameInput, nameError, "");
});

emailInput.addEventListener("input", () => {
  if (emailError.textContent) setFieldError(emailInput, emailError, "");
});

agreeCheckbox.addEventListener("change", () => {
  if (termsError.textContent) setFieldError(agreeCheckbox, termsError, "");
});

form.addEventListener("submit", async (event) => {
  // Ngăn trình duyệt reload trang mặc định khi submit
  event.preventDefault();
  successBanner.hidden = true;

  const { isValid, fullName, email, password } = validateForm();
  if (!isValid) {
    return;
  }

  const passwordHash = await hashPasswordForStorage(password);
  const users = getStoredUsers();

  users.push({
    fullName,
    email,
    passwordHash,
    agreedTerms: true,
    createdAt: new Date().toLocaleString("vi-VN")
  });

  localStorage.setItem(STORAGE_KEY, JSON.stringify(users));

  // Dùng textContent để tránh XSS khi hiển thị tên người dùng
  successBanner.textContent = `Đăng ký thành công! Chào mừng ${fullName}, thông tin đã được lưu an toàn vào LocalStorage.`;
  successBanner.hidden = false;

  form.reset();
  passwordInput.type = "password";
  togglePwBtn.textContent = "Hiện";
  updatePasswordChecklist("");
  renderSavedUsers();
});

clearStorageBtn.addEventListener("click", () => {
  localStorage.removeItem(STORAGE_KEY);
  successBanner.hidden = true;
  renderSavedUsers();
});

renderSavedUsers();
