
document.addEventListener("DOMContentLoaded", function () {
    const scanForm = document.getElementById("scanForm");
    const scanButton = document.getElementById("scanButton");

    if (scanForm && scanButton) {
        scanForm.addEventListener("submit", function () {
            scanButton.disabled = true;
            scanButton.textContent = "Assessment in progress...";
        });
    }

    const deleteForms = document.querySelectorAll(
        'form[action*="/delete/"]'
    );

    deleteForms.forEach(function (form) {
        form.addEventListener("submit", function (event) {
            const confirmed = confirm(
                "Are you sure you want to delete this scan record?"
            );

            if (!confirmed) {
                event.preventDefault();
            }
        });
    });
});
