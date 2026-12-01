"use strict";
var prepare = document.querySelector("[data-approve-all]");
if (prepare) prepare.addEventListener("submit", function () {
  prepare.querySelector("[role=status]").hidden = false;
  prepare.querySelector("button").disabled = true;
});
