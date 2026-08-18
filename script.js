
/*
    ============================================
       AES-256-GCM ENCRYPTION APPLICATION
    ============================================

    Encryption process:

    Password
       ↓
    PBKDF2 + SHA-256
       ↓
    AES-256 key
       ↓
    AES-256-GCM
       ↓
    Ciphertext

    Every encryption gets:
        - New random salt
        - New random IV

    The password is NEVER stored.
*/


/*
    ============================================
       DOM ELEMENTS
    ============================================
*/

const message = document.getElementById("message");

const secretKey = document.getElementById("secretKey");

const encryptBtn = document.getElementById("encryptBtn");

const decryptBtn = document.getElementById("decryptBtn");

const resetBtn = document.getElementById("resetBtn");

const resultModal = document.getElementById("resultModal");

const resultBox = document.getElementById("resultBox");

const resultTitle = document.getElementById("resultTitle");

const resultText = document.getElementById("resultText");

const copyBtn = document.getElementById("copyBtn");

const closeBtn = document.getElementById("closeBtn");


/*
    ============================================
       CRYPTOGRAPHIC CONSTANTS
    ============================================
*/


// AES key size
const AES_KEY_LENGTH = 256;


// PBKDF2 iterations
const PBKDF2_ITERATIONS = 310000;


// Salt size = 16 bytes
const SALT_LENGTH = 16;


// AES-GCM IV = 12 bytes
const IV_LENGTH = 12;


/*
    ============================================
       PASSWORD → AES KEY
    ============================================
*/

async function deriveKey(password, salt) {

    const encoder = new TextEncoder();


    /*
        Convert password into key material.
    */

    const passwordKey =
        await crypto.subtle.importKey(

            "raw",

            encoder.encode(password),

            {
                name: "PBKDF2"
            },

            false,

            [
                "deriveKey"
            ]
        );


    /*
        Derive AES-256 key using PBKDF2.
    */

    const key =
        await crypto.subtle.deriveKey(

            {
                name: "PBKDF2",

                salt: salt,

                iterations: PBKDF2_ITERATIONS,

                hash: "SHA-256"
            },

            passwordKey,

            {
                name: "AES-GCM",

                length: AES_KEY_LENGTH
            },

            false,

            [
                "encrypt",
                "decrypt"
            ]
        );


    return key;
}


/*
    ============================================
       BYTE ARRAY → BASE64
    ============================================
*/

function arrayBufferToBase64(buffer) {

    const bytes = new Uint8Array(buffer);

    let binary = "";


    for (const byte of bytes) {

        binary += String.fromCharCode(byte);

    }


    return btoa(binary);
}


/*
    ============================================
       BASE64 → BYTE ARRAY
    ============================================
*/

function base64ToUint8Array(base64) {

    const binary = atob(base64);

    const bytes = new Uint8Array(binary.length);


    for (let i = 0; i < binary.length; i++) {

        bytes[i] = binary.charCodeAt(i);

    }


    return bytes;
}


/*
    ============================================
       ENCRYPT
    ============================================
*/

async function encrypt() {

    const password = secretKey.value;

    const plaintext = message.value;


    /*
        Password validation
    */

    if (password.length === 0) {

        alert("Please enter a secret key.");

        return;
    }


    /*
        Strong password requirement
    */

    if (password.length < 8) {

        alert(
            "Secret key must contain at least 8 characters."
        );

        return;
    }


    /*
        Message validation
    */

    if (plaintext.length === 0) {

        alert("Please enter some text to encrypt.");

        return;
    }


    try {

        /*
            Generate random salt.

            Salt does NOT need to be secret.
        */

        const salt =
            crypto.getRandomValues(
                new Uint8Array(SALT_LENGTH)
            );


        /*
            Generate random IV.

            IV must be unique for each encryption.
        */

        const iv =
            crypto.getRandomValues(
                new Uint8Array(IV_LENGTH)
            );


        /*
            Derive AES-256 key from password.
        */

        const key =
            await deriveKey(
                password,
                salt
            );


        /*
            Convert plaintext to UTF-8.
        */

        const encoder = new TextEncoder();

        const encodedMessage =
            encoder.encode(plaintext);


        /*
            AES-256-GCM encryption.
        */

        const ciphertext =
            await crypto.subtle.encrypt(

                {
                    name: "AES-GCM",

                    iv: iv
                },

                key,

                encodedMessage
            );


        /*
            Create encrypted package.

            Everything except the password
            can safely be included here.
        */

        const encryptedPackage = {

            version: 1,

            algorithm: "AES-256-GCM",

            kdf: "PBKDF2-SHA-256",

            iterations: PBKDF2_ITERATIONS,

            salt:
                arrayBufferToBase64(salt),

            iv:
                arrayBufferToBase64(iv),

            ciphertext:
                arrayBufferToBase64(ciphertext)
        };


        /*
            Convert package to JSON.
        */

        const finalOutput =
            JSON.stringify(
                encryptedPackage
            );


        /*
            Display result.
        */

        showResult(
            "Code is Encrypted",
            finalOutput,
            "pink"
        );


        /*
            Clear plaintext from main textbox.

            This prevents accidentally leaving
            plaintext visible after encryption.
        */

        message.value = "";


    }
    catch (error) {

        console.error(error);

        alert(
            "Encryption failed. Please try again."
        );
    }
}


/*
    ============================================
       DECRYPT
    ============================================
*/

async function decrypt() {

    const password = secretKey.value;

    const encryptedText = message.value;


    /*
        Password validation
    */

    if (password.length === 0) {

        alert("Please enter the secret key.");

        return;
    }


    /*
        Ciphertext validation
    */

    if (encryptedText.length === 0) {

        alert("Please enter encrypted text.");

        return;
    }


    try {

        /*
            Convert JSON back into object.
        */

        const encryptedPackage =
            JSON.parse(encryptedText);


        /*
            Validate encryption format.
        */

        if (
            encryptedPackage.version !== 1 ||
            encryptedPackage.algorithm !== "AES-256-GCM" ||
            encryptedPackage.kdf !== "PBKDF2-SHA-256"
        ) {

            throw new Error(
                "Unsupported encryption format."
            );
        }


        /*
            Get salt.
        */

        const salt =
            base64ToUint8Array(
                encryptedPackage.salt
            );


        /*
            Get IV.
        */

        const iv =
            base64ToUint8Array(
                encryptedPackage.iv
            );


        /*
            Get ciphertext.
        */

        const ciphertext =
            base64ToUint8Array(
                encryptedPackage.ciphertext
            );


        /*
            Derive the same AES key
            using the entered password.
        */

        const key =
            await deriveKey(
                password,
                salt
            );


        /*
            AES-GCM decryption.

            IMPORTANT:

            AES-GCM automatically verifies
            the authentication tag.

            If the password is wrong or the
            ciphertext has been modified,
            this operation throws an error.
        */

        const decryptedData =
            await crypto.subtle.decrypt(

                {
                    name: "AES-GCM",

                    iv: iv
                },

                key,

                ciphertext
            );


        /*
            Convert bytes back to text.
        */

        const decoder =
            new TextDecoder();

        const decryptedText =
            decoder.decode(
                decryptedData
            );


        /*
            Display result.
        */

        showResult(
            "Code is Decrypted",
            decryptedText,
            "yellow"
        );


    }
    catch (error) {

        console.error(error);

        alert(
            "Decryption failed!\n\n" +
            "Possible reasons:\n" +
            "• Wrong secret key\n" +
            "• Corrupted encrypted data\n" +
            "• Modified ciphertext\n" +
            "• Invalid encryption format"
        );
    }
}


/*
    ============================================
       SHOW RESULT
    ============================================
*/

function showResult(
    title,
    result,
    backgroundColor
) {

    resultTitle.textContent = title;

    resultText.value = result;

    resultBox.style.backgroundColor =
        backgroundColor;

    resultModal.style.display = "flex";
}


/*
    ============================================
       RESET
    ============================================
*/

function reset() {

    message.value = "";

    secretKey.value = "";

    resultText.value = "";

    resultModal.style.display = "none";
}


/*
    ============================================
       COPY RESULT
    ============================================
*/

async function copyResult() {

    try {

        await navigator.clipboard.writeText(
            resultText.value
        );

        copyBtn.textContent = "COPIED!";


        setTimeout(() => {

            copyBtn.textContent = "COPY";

        }, 1500);

    }
    catch (error) {

        alert(
            "Could not copy the result."
        );
    }
}


/*
    ============================================
       CLOSE RESULT
    ============================================
*/

function closeResult() {

    resultModal.style.display = "none";
}


/*
    ============================================
       BUTTON EVENTS
    ============================================
*/

encryptBtn.addEventListener(
    "click",
    encrypt
);


decryptBtn.addEventListener(
    "click",
    decrypt
);


resetBtn.addEventListener(
    "click",
    reset
);


copyBtn.addEventListener(
    "click",
    copyResult
);


closeBtn.addEventListener(
    "click",
    closeResult
);
