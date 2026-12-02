const form = document.getElementById("input")

form.addEventListener("submit",async function(event){
    event.preventDefault();

    const usn = document.getElementById("usn").value;
    const psw = document.getElementById("psw").value;
    const url = document.getElementById("url").value;

    try {
        const response = await fetch("/", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ usn: usn, psw: psw, url: url })
        });

        const data = await response.json();

        if (response.ok) {
            console.log("Success:", data);
        } else {
            alert(data.detail || "Login failed");
        }
    } catch (error) {
        console.error("Error connecting to server:", error);
    }
});
