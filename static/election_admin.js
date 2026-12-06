const selectAllVoters = document.getElementById("select-all-voters");
const availableVoters = document.querySelectorAll(".available-voters input[name='user_id']");

if (selectAllVoters) {
  selectAllVoters.addEventListener("change", () => {
    availableVoters.forEach((checkbox) => {
      checkbox.checked = selectAllVoters.checked;
    });
  });

  availableVoters.forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      selectAllVoters.checked = [...availableVoters].every((item) => item.checked);
    });
  });
}
