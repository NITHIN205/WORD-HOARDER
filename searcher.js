const form = document.getElementById("input");
const disp = document.getElementById("disp");

form.addEventListener("submit", async function (event) {
    event.preventDefault();

    const url = document.getElementById("url").value.trim();
    disp.textContent = "Searching database...";

    try {
        const response = await fetch(`/search?s=${encodeURIComponent(url)}`);
        const result = await response.json();

        if (!response.ok) {
            disp.textContent = `Error: ${JSON.stringify(result.detail)}`;
            return;
        }

        if (result.url === "") {
            disp.textContent = "No entry found.";
            return;
        }

        disp.textContent =
            `Username: ${result.usn} | Password: ${result.psw} | URL: ${result.url}`;
    } catch (error) {
        console.error("Request failed:", error);
        disp.textContent = "Could not connect to server.";
    }
});