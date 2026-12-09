/* ============================================================================
   도운세무회계 · 세금환급조회 — 브랜드 / 서비스명 / 제휴 세무사 설정
   (사이트 전체의 단일 설정 파일)

   ─ 다른 세무사·세무법인과 함께 운영할 때 ─────────────────────────────
   아래 PARTNER_BRAND 값만 바꾸면 사이트의 모든 표기가 함께 바뀝니다.
   HTML·worker.js·CSS 는 손대지 않아도 됩니다.
   (브랜드명, 로고 글자, 서비스명, 제휴 사무소명, 연락처,
    검색 제목·설명, 역할 안내 문구까지 이 객체 하나에서 나옵니다.)
   ========================================================================== */
window.PARTNER_BRAND = {
  /* 브랜드 (세무사무소) */
  brandName: "도운세무회계",
  brandMark: "도",
  brandEn: "DOUN TAX",

  /* 공식 로고 이미지 경로. 비우면 글자 배지(brandMark)+브랜드명으로 표시된다. */
  brandLogo: "/assets/doun-logo.png",

  /* 서비스명 */
  serviceName: "세금환급조회",
  serviceLabel: "세금환급조회 · 경정청구",

  /* 세무 검토·신고를 수행하는 사무소 */
  partnerFirm: "도운세무회계사무소",
  partnerShort: "도운세무회계",

  /* 검색·공유 표기 */
  pageTitle: "세금환급조회 · 경정청구",
  description:
    "최근 5년간 더 납부한 법인세·종합소득세와 누락된 세액공제를 1분 만에 확인하는 세금환급조회. {partner} 소속 세무사의 정밀 검토를 무료로 신청하세요.",
  siteUrl: "https://biz-partners-web.frinion22.workers.dev",

  /* 역할 구분 문구 (세무사법상 오해 소지 방지) */
  roleNotice:
    "세무 검토 및 경정청구 신고는 {partner} 소속 세무사가 수행합니다.",

  /* 연락처 */
  contacts: [
    { name: "이정재 이사", phone: "010-9305-7175", tel: "+821093057175" },
    { name: "박준원 이사", phone: "010-4497-0602", tel: "+821044970602" }
  ],
  phone: "010-4497-0602",
  tel: "+821044970602",

  /* 문의 이메일. 비워 두면 이메일 표기·링크를 아예 그리지 않는다. */
  email: ""
};

(function () {
  var B = window.PARTNER_BRAND;

  function fill(selector, value) {
    if (value == null) return;
    var nodes = document.querySelectorAll(selector);
    for (var i = 0; i < nodes.length; i++) nodes[i].textContent = value;
  }

  function fillHref(selector, value) {
    if (!value) return;
    var nodes = document.querySelectorAll(selector);
    for (var i = 0; i < nodes.length; i++) nodes[i].setAttribute("href", value);
  }

  /* 브랜드 로고: [data-logo] 이미지에 brandLogo 를 채우고, 로고가 있으면
     글자 배지·브랜드명 텍스트를 CSS(html.has-brand-logo)로 감춘다.
     다른 세무사로 바꿀 때는 brandLogo 값만 그 사무소 로고 경로로 바꾸면 된다. */
  function applyLogo() {
    var logos = document.querySelectorAll("[data-logo]");
    var url = B.brandLogo ? String(B.brandLogo) : "";
    var i;

    if (!url) {
      document.documentElement.classList.remove("has-brand-logo");
      for (i = 0; i < logos.length; i++) logos[i].style.display = "none";
      return;
    }

    document.documentElement.classList.add("has-brand-logo");
    for (i = 0; i < logos.length; i++) {
      var img = logos[i];
      if (!img.tagName || img.tagName.toLowerCase() !== "img") continue;
      img.setAttribute("alt", B.brandName);
      img.setAttribute("src", url);
      img.addEventListener("error", function () {
        /* 로고를 못 불러오면 글자 배지로 되돌린다. */
        document.documentElement.classList.remove("has-brand-logo");
      });
    }
  }

  function apply() {
    applyLogo();

    var title = B.pageTitle + " | " + B.brandName;
    var description = String(B.description || "").replace("{partner}", B.partnerFirm);

    /* 메인(경정청구 조회) 페이지에서만 제목·설명을 덮어쓴다. 404 등은 자기 제목을 쓴다. */
    if (document.body && document.body.getAttribute("data-page") === "refund") {
      document.title = title;
      var desc = document.querySelector('meta[name="description"]');
      if (desc) desc.setAttribute("content", description);
      var ogTitle = document.querySelector('meta[property="og:title"]');
      if (ogTitle) ogTitle.setAttribute("content", title);
      var ogDesc = document.querySelector('meta[property="og:description"]');
      if (ogDesc) ogDesc.setAttribute("content", description);
      var ogUrl = document.querySelector('meta[property="og:url"]');
      if (ogUrl) ogUrl.setAttribute("content", B.siteUrl + "/");
    }

    fill("[data-brand]", B.brandName);
    var homeLink = document.querySelector(".brand");
    if (homeLink) homeLink.setAttribute("aria-label", B.brandName + " " + B.serviceName + " 홈");
    fill("[data-brand-mark]", B.brandMark);
    fill("[data-brand-en]", B.brandEn);
    fill("[data-service]", B.serviceName);
    fill("[data-service-label]", B.serviceLabel);
    fill("[data-hero-badge]", B.brandName + " · " + B.serviceName);
    fill("[data-partner]", B.partnerFirm);
    fill("[data-partner-short]", B.partnerShort);
    fill("[data-role-notice]", String(B.roleNotice || "").replace("{partner}", B.partnerFirm));
    fill("[data-phone]", B.phone);

    fillHref("[data-phone-link]", "tel:" + B.tel);

    /* 이메일은 값이 있을 때만 채운다. 비어 있으면 빈 mailto: 링크를 만들지 않는다. */
    if (B.email) {
      fill("[data-email]", B.email);
      fillHref("[data-email-link]", "mailto:" + B.email);
    }

    /* 하단 연락처 목록은 contacts 배열에서 그려 넣는다. */
    var holder = document.getElementById("footerContacts");
    if (holder) {
      holder.innerHTML = "";
      for (var i = 0; i < B.contacts.length; i++) {
        var c = B.contacts[i];
        var span = document.createElement("span");
        span.className = "footer-contact";
        var name = document.createElement("em");
        name.textContent = c.name;
        var link = document.createElement("a");
        link.href = "tel:" + c.tel;
        link.textContent = c.phone;
        span.appendChild(name);
        span.appendChild(link);
        holder.appendChild(span);
      }
      if (B.email) {
        var mail = document.createElement("span");
        mail.className = "footer-contact";
        var mailLink = document.createElement("a");
        mailLink.href = "mailto:" + B.email;
        mailLink.textContent = B.email;
        mail.appendChild(mailLink);
        holder.appendChild(mail);
      }
    }

    /* 상담 배너의 연락처 줄도 같은 contacts 배열에서 그린다. */
    var contactLines = document.getElementById("contactLines");
    if (contactLines) {
      contactLines.innerHTML = "";
      for (var j = 0; j < B.contacts.length; j++) {
        var ct = B.contacts[j];
        var a = document.createElement("a");
        a.href = "tel:" + ct.tel;
        a.textContent = ct.name + " " + ct.phone;
        contactLines.appendChild(a);
      }
      if (B.email) {
        var mailA = document.createElement("a");
        mailA.href = "mailto:" + B.email;
        mailA.textContent = B.email;
        contactLines.appendChild(mailA);
      }
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", apply);
  } else {
    apply();
  }
})();
