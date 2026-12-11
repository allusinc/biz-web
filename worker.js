/**
 * Biz Partners Tax Refund Backend Worker (Cloudflare Workers)
 *
 * Endpoints
 *  - GET  /api/health
 *  - POST /api/hometax/auth   : 홈택스 간편인증 요청 (Tilko v2.0 SimpleAuthRequest)
 *  - POST /api/hometax/status : 홈택스 승인 여부만 확인 (logincheck 1회 — 폴링용 경량)
 *  - POST /api/hometax/check  : 인증확인 + 사업장목록 + 최근 5년 세액/매출/매입 + 예상환급 산출
 *  - POST /api/comwel/auth    : 고용·산재토탈서비스 간편인증 요청 (2단계)
 *  - POST /api/comwel/check   : 인증확인 + 상시근로자/보수총액 조회 (2단계)
 *
 * Tilko request rules (re-verified 2026-12-08 against api.tilko.net error codes)
 *  - ⚠ 2026-12-08 정정: 홈택스 간편인증은 **v1.0 계열이 정본**이다.
 *    틸코 공식 샘플(Tilkoblet/C# UnitTest/kr/go/hometax/*_간편인증용.cs)과
 *    tilko.net API STATUS 목록 모두
 *      /api/v1.0/hometaxsimpleauth/simpleauthrequest   (간편인증 요청)
 *      /api/v1.0/hometaxsimpleauth/logincheck          (완료여부 확인)
 *      /api/v1.0/hometaxsimpleauth/mybusinessregistrations2 (내 사업자등록정보)
 *      /api/v1.0/hometaxsimpleauth/{uternaat32,uternaaz110/...,uteetbda01/...,utecrcb01x}
 *    를 한 가족으로 묶는다. v2.0 세션 토큰을 v1.0 데이터 API 에 넣으면
 *    "간편인증 로그인 요청이 실패했습니다. ()" —사유가 비어 있는 오류— 가 돌아온다.
 *    (v2.0 으로 발급한 토큰은 v2.0 LoginCheck/MyBusinessRegistrations2/UTERNAAT32 에서만 통한다.)
 *  - v1.0 은 인증 필드를 최상위 평면으로 받는다. v2.0 LoginCheck 만 "Auth" 로 감싼다.
 *  - Every v1.0 data endpoint needs `BusinessNumber` (사업자등록번호) **AES 암호화**.
 *          Missing it => "값은 null일 수 없습니다. 매개 변수 이름: s"; plain text =>
 *          "Base-64 문자 배열 또는 문자열의 길이가 잘못되었습니다."
 *  - UTERNAAT32 needs `Year` (귀속연도), and is STRICT (an unknown parameter => 8801026).
 *  - UTEETBDA01/MaeChul·MaeIb 는 `Year` 를 받지 않는다 — StartDate/EndDate(평문, yyyyMMdd)를 받는다.
 *    (2026-12-10.9 데모 문서 실측으로 정정. Year 를 보내면 8801026.) 기간을 1년 안으로 나눠 보낸다.
 *  - UTECRCB013/005 (현금영수증) 도 StartDate/EndDate(평문)를 받는다(문서 기본값 90일).
 *  - UTERNAAZ110/{JongHabSoDeugSe,BuGaGaChiSe}/NapBu and UTERNAAZ111/WonCheonSe/NapBu
 *          accept Year/Quarter/dates or none at all — BusinessNumber is the only required one.
 *          (UTERNAAZ110/WonCheonSe/NapBu does not exist: 404.)
 *  - logincheck / mybusinessregistrations2 / mybizinfo 는 **미승인 세션이면 HTTP 500**
 *    ("An error has occurred.") 만 돌려주고 사유를 주지 않는다. 승인 전에는 이 500 과
 *    '아직 승인 안 됨' 을 구분할 수 없으므로, check 는 이들을 "확인 불가"로 보고
 *    사업자번호가 필요 없는 첫 데이터 호출(신고도움)로 인증 여부를 최종 확인한다.
 *  - ATESFZAA001R04/MyeongSeSeo/List is not exposed on this plan (404) — optional job.
 *
 *  ⚠ 2026-12-09 정정 — 고용·산재토탈은 **v2.0 계열이 정본**이고, 데이터 API는 `Auth` 객체로 감싼다.
 *    (tilko.net/Help/Api 문서 실측: /api/v2.0/KcomwelSimpleAuth/SimpleAuthRequest,
 *     /LoginCheck, /SelectGeunrojaGyIryeok, /SelectBosuJeopsuList)
 *    - SimpleAuthRequest 만 평면 필드, 나머지는 {"Auth": {...}}.
 *    - 필수: IdentityNumber·PrivateAuthType·UserName·UserCellphoneNumber
 *            + UserGroupFlag(사업장1/개인2/사무대행3/의료기관4)
 *            + IndividualFlag(대표자1 등)
 *            + SelectBosuJeopsuList 는 BoheomYear(YYYY) 추가 필수.
 *    - 이 필수값이 빠지면 7701002(필수 입력 속성 값이 누락되었습니다) /
 *      8801026(예기치 않은 오류) 가 돌아온다. v1.0 평면 호출 + Year 파라미터가
 *      그 원인이었다.
 *    - 문서는 Auth 객체의 모든 문자열 필드(Token·CxId·TxId·ReqTxId·플래그 포함)를
 *      [암호화]로 표기한다. 평문으로 보내면 LoginCheck 가 사유 없이
 *      HTTP 500 "An error has occurred." 만 돌려주고 포인트도 차감되지 않는다
 *      (2026-12-09 17:32 틸코 포인트 로그: 고용산재 인증요청 100P만 있고 로그인 체크 0건).
 *      → Auth 객체·데이터 필드를 전부 AES 암호화해서 보낸다.
 *
 *  ✅ 2026-12-10 실측 확정 (api.tilko.net 직접 프로브, work/tilko/probe8.py·probe9.py)
 *    - SelectGeunrojaGyIryeok / SelectBosuJeopsuList 의 최상위 `BusinessNumber` 는
 *      **AES 암호문**이어야 한다(문서 표기: "암호화 후 BASE64 인코딩").
 *        · 평문 "2141094969"        → HTTP 500 "An error has occurred."  (포인트 차감 없음)
 *        · AES 암호문                → HTTP 200, 정상 응답 경로(과금 없음)
 *      평문 때문에 12-10 12:13 사용자 실테스트의 두 데이터 호출이 모두 실패했다(포인트 로그에
 *      SelectGeunrojaGyIryeok/SelectBosuJeopsuList 차감 0건, 500 만 발생).
 *    - `UserGroupFlag`·`IndividualFlag`·`BoheomFg`·`GyStatusCd`·`BoheomYear` 는 평문이 정상.
 *      (평문으로 보내도 500 이 나지 않는 것을 확인)
 *
 *  ✅ 2026-12-10.7 실측 확정 (api.tilko.net 직접 프로브, work/tilko/probe10.py — 가짜 토큰)
 *    - 두 데이터 API 는 최상위 `GwanriNo` 필드를 **생략하면 안 된다**. 생략하면 틸코 C# 백엔드가
 *      널 참조로 죽어 `ErrorCode 7701001` "일시적인 장애가 발생하였습니다" + ErrorLog
 *      "개체 참조가 개체의 인스턴스로 설정되지 않았습니다" 를 돌려준다(과금 없음).
 *        · GwanriNo 생략                        → 7701001  (12:13 실테스트 데이터 호출 전부 이 상태)
 *        · GwanriNo "" (평문, 빈 문자열)         → 8801009 / OACX_TOKEN_ERROR (규격 통과)
 *        · GwanriNo 더미값 평문·암호문 둘 다      → 8801009 (암호화는 불필요)
 *    - SelectGeunrojaGyIryeok 은 `GeunrojaNm` 도 함께 보낸다(빈 문자열 허용). 둘 중 GwanriNo 가 핵심.
 *    - `GeunrojaRgNo`(주민번호)는 아예 보내지 않는다 — 암호화 대상 필드라 빈 문자열도 9910017.
 *    - 파라미터 검증을 통과한 호출은 토큰 검증에서 실패해도 100P 가 차감된다(16:23 프로브로 확인).
 *      토큰 검증만 보려는 프로브도 포인트를 쓴다.
 *
 *  ✅ 2026-12-10.9 실측 확정 (틸코 공식 데모 문서 = 요청 스펙 원본, work/tilko/docs/demo/)
 *    실테스트(FR-261210-9690, 사업자 116-54-00588) 5년 매출·직원 누락의 원인 4가지:
 *    1) `mybusinessregistrations2`·`logincheck`·`uternaat32` 는 **Auth 객체(Auth.*)로 감싼 규격**이다.
 *       평면(CxId·Token…)으로 보내면 틸코가 오류 없이 Status OK + 빈 결과를 돌려줘
 *       "홈택스 사업장 목록에 없음"이 됐다(사업자 상태·상호·업태가 통째로 비어 있던 이유).
 *       → 데이터 API(납부서·전자세금계산서·현금영수증)만 평면이고, 인증계열 3개는 Auth 객체다.
 *    2) `UTEETBDA01/MaeChul·MaeIb` 는 `Year` 를 받지 않는다. **StartDate/EndDate(평문, yyyyMMdd)** 를
 *       받고, 없으면 오늘부터 90일만 조회한다. Year 를 보내면 규격 오류(8801026·널 참조)로 떨어진다.
 *    3) `UTECRCB013/005`(현금영수증)도 StartDate/EndDate(평문)를 받고 기본 90일만 조회한다.
 *       (화면의 현금영수증 매출 1,956,566원은 90일치였고, 게다가 합계가 부가세(vaTxamt)로 잡히는
 *        버그였다 — 이제 totaTrsAmt(총금액)로 합산한다.)
 *    4) 납부서 3종은 `BusinessNumber`(암호문) + StartDate/EndDate(평문)를 받는다. 날짜를 안 보내면
 *       기본 30일만 조회해 "조회된 데이터가 없습니다"가 됐다.
 *    + 배달·카드 매출이 대부분인 음식점은 전자세금계산서가 없어 5년 매출이 0으로 보인다.
 *      간편인증으로 받을 수 있는 **부가가치세 신고서(UTERNAAZ110/BuGaGaChiSe/SinGo)** 의
 *      `stasAmt`(공급가액)가 사실상 유일한 연매출 근거다 → vatReturn 잡으로 수집한다.
 *      (필드 뜻: stasAmt=공급가액, ogntxSbtrPmtTxamt=납부금액, txnrmStrtDt/EndDt=과세기간,
 *       rtnDt=접수일 — 홈택스 신고결과 필드매핑 기준.)
 *    + Kcomwel 보수총액(SelectBosuJeopsuList)은 BoheomYear 1개년만 받으므로 5개년을 연도별 호출한다
 *      (빈 응답 2년 연속이면 중단 — 포인트 보호). 근로자 수는 5년치를 합쳐 중복 제거하고
 *      대표자 본인(간편인증 성명과 동일)은 제외한다.
 *
 *  ✅ 2026-12-10.11 실측 확정 (실테스트 AUTH-OK-261210-4427, 20:42 / 틸코 포인트 사용내역 대조)
 *    .10 배포 뒤 10건 중 4건(전자세금계산서 매출·매입, 현금영수증 매출·매입)이 8801026 으로 남았고
 *    매출·납부세액은 여전히 0.0 이었다. 틸코 포인트 사용내역과 대조한 결론:
 *    1) **UTECRCB013/005(현금영수증)·UTEETBDA01(전자세금계산서)은 조회기간(StartDate/EndDate)도
 *       귀속연도(Year)도 받지 않는다.** 하나라도 실으면 규격 검증 단계에서 8801026(0P)으로
 *       즉시 거부된다 — 20:42 실행의 포인트 내역에 이 4개 API 이름이 **한 번도** 없고(과금 0),
 *       같은 날 16:31 실행의 현금영수증 매출(기간 없이 호출)만 50P 로 과금되어 1,956,566원을
 *       실제로 돌려줬다. .10 의 "연도별 StartDate/EndDate" 는 이 4개 API 에서는 성립하지 않는다.
 *       → 인증 필드(+현금영수증은 사업자번호)만 보내고 기본 조회창(최근 90일) 결과를 쓴다.
 *    2) 같은 실행에서 납부서 3종·부가세 신고서는 **과금됐다**(1,300P) — 요청 규격은 통과했고
 *       홈택스가 돌려준 행이 없다는 뜻이다. 그래서 .11 은 (a) 연도 창을 365일 이내로 자르고
 *       (2024년은 윤년 366일이라 반드시 잘라야 한다) (b) 결과가 0행이면 기간 없이 1회 더
 *       확인하며 (c) **API별 응답 행 수·상태·키를 시트 '비고'에 그대로 남긴다**. 다음 실행에서
 *       "행이 0개인지, 키가 다른지"가 시트만 보고 판별된다.
 *    3) 사업장 목록(mybusinessregistrations2)은 Status OK + 빈 목록으로 와도 200P 를 아끼려고
 *       그대로 채택하던 로직이 원인이었다(→ 미확인(목록없음)). .11 은 OK+0행이면 필드 별칭을
 *       한 번 바꿔 다시 확인하고, 그래도 비면 신고도움(SessionMap) 값으로 상호·사업자상태를 보충한다.
 *
 *  ✅ 2026-12-10.10 실측 확정 (실테스트 FR-261210-2234, 사업자 116-54-00588, 17:48)
 *    .9 배포 후 16건이 **모두 0P**(과금 전 거부)로 실패한 원인:
 *    1) 5년치를 한 번에 StartDate/EndDate 로 보냈다. 데모 문서(UTERNAAZ110 JongHabSoDeugSe NapBu)에
 *       "사업자번호가 있으면 검색기간은 365일"이라 적혀 있다 — 1,805일 요청은 규격에서 거부된다.
 *       → 납부서·부가세 신고서·현금영수증·전자세금계산서를 **연도별(1년 이내)**로 나눠 부른다.
 *         한 해가 거부되면 **반으로 한 번만** 쪼개 보고, 그래도 안 되면 날짜 없이 1회(기본 조회창
 *         30~90일)로 폴백한다. 16건 전부 0건이 되는 일은 다시 없게 한다.
 *    2) 올해 범위의 EndDate 가 `20261231`(미래 날짜)이었다 → 종료일은 오늘로 자른다.
 *    3) 사업장 목록(Auth 객체)의 휴대폰 필드 이름은 `UserCellphone` 이다. `UserCellphoneNumber`
 *       로만 보내면 **오류 없이 Status OK + 빈 목록**이 와서 "사업장 없음"이 됐다.
 *       → 둘 다 보내고, 실패하면 별칭 없이 → 평면 순으로 재시도한다.
 *    + 한 번의 조회에서 틸코 호출은 최대 48회로 제한(Cloudflare subrequest 50 보호).
 *      같은 오류가 두 번 연속이면 그 항목의 남은 연도는 건너뛰고 폴백으로 넘어간다.
 *
 *  ⚠ 2026-12-10 폴링 판정 보강
 *    - 간편인증 앱에서 승인하기 전에는 LoginCheck 가 `토큰 검증 실패`(OACX_TOKEN_ERROR)를 돌려준다.
 *      이걸 곧바로 `expired`로 분류하면 첫 폴링(12초)에서 "인증이 안 됐다"로 멈춘다.
 *      → 인증 요청 시각(authAt)을 받아 3분(COMWEL_TOKEN_GRACE_MS) 안의 토큰 오류는 `pending`으로 본다.
 *      → 명백한 거절·만료 문구(AUTH_REJECT_RE)는 그대로 사유를 보여 준다.
 *
 *  ⚠ 2026-12-10.5 승인대기 UX 보강 (12:31 실테스트 — LoginCheck 3회 후 중단)
 *    - 폰 승인 직후 '승인 완료' 버튼을 누르면 공단 반영 시차(2~5초)로 pending 이 오고,
 *      프론트가 그대로 멈춰 "아직 승인이 확인되지 않았습니다"에 갇히는 문제.
 *      → 확인 응답이 pending 이면 4초 간격 3회 더 확인한 뒤에만 안내하고, 자동 확인은 계속된다.
 *      → 자동 확인은 인증 알림 후 6초 뒤 첫 시도, 이후 8초 간격 최대 8회(20P×8 = 최대 160P).
 *
 *  ✅ 2026-12-10.14 실측 확정 — 1단계 자동 조회가 시작되지 않은 원인 / 2단계가 곧바로 중단된 원인
 *    1) **v1.0 logincheck 는 이 계약에서 죽어 있다.** 가짜 토큰으로 네 모양
 *       (object:number · flat:number · object:alias · object:tokenenc) 을 모두 보냈으나 전부
 *       HTTP 500 "An error has occurred." 만 돌아오고 과금도 사유도 없었다. 그래서 21:45 자동 확인은
 *       영원히 '미승인'으로 남고, 틸코 포인트 내역에 logincheck 가 0건이었다.
 *       같은 본문을 `/api/v2.0/HometaxSimpleAuth/LoginCheck` 로 보내면 HTTP 200 · Status Error ·
 *       ErrorCode 8801009 · TargetCode OACX_TOKEN_ERROR · Result false 로 정상 응답한다
 *       (공식 데모 H-LoginCheck.html 의 URL·BODY 와 일치). 승인되면 Status OK / Result true.
 *       → hometaxLoginCheck() 는 v2.0 을 정본으로 쓰고, 4번째 확인부터는 사업장목록(200P)으로
 *         승인을 확정한다(승인 전 500·과금 없음 / 승인 뒤 OK·목록 → 그 목록을 /check 로 넘겨 200P 절약).
 *    2) **사업자번호 없는 데이터 호출(신고도움)은 승인 판정에 쓸 수 없다.** 가짜 토큰으로도
 *       Status OK + 4행이 왔고, 전자세금계산서·현금영수증까지 OK/빈 결과가 왔다 — 승인 전 조회를
 *       하면 '환급 0원'이 정상 결과처럼 보인다. 그래서 /check 는 LoginCheck 가 '미승인'이면
 *       데이터 호출을 하나도 하지 않고 곧바로 돌려보낸다(probeHometaxAuth 폐기).
 *    3) **2단계가 7회(20P×7) 만에 "인증 상태를 확인하지 못했습니다"로 끝난 원인**: .10~.13 의
 *       comwelLoginVerdict 가 (a) OACX_TOKEN_ERROR 가 아닌 TargetCode 가 오면 곧바로 '실패'로
 *       멈추고 (b) 3분이 지난 뒤의 토큰 오류를 '만료'로 처리했다. 사용자가 막 승인한 순간에도
 *       이 규칙에 걸려 끝났고, detail 은 "구분 XXX"(영문)라 화면 필터에 걸러져 아무 사유도 안 보였으며
 *       showCheck 가 그대로라 "자동 확인 중 · 눌러도 자동 확인은 계속됩니다"가 남아 있었다.
 *       → 승인 전 응답은 어떤 코드로 오더라도 '대기'로 두고(명시 만료·한글 거절 사유만 중단),
 *         detail 에 "코드·구분·사유"를 항상 담고, 확인을 멈출 때는 그 줄을 숨긴다.
 *
 *  🚨 2026-12-10.15 긴급 복구 — `.14` 회귀
 *    `.14` 는 1단계 승인 확인을 v2.0 `HometaxSimpleAuth/LoginCheck` 로 바꿨는데, 이 서버는
 *    v1.0 `simpleauthrequest` 로 토큰을 발급한다. v2.0 LoginCheck 는 v1.0 토큰을 읽지 못해
 *    **폰에서 승인을 마쳐도 영원히 8801009/OACX_TOKEN_ERROR** 를 돌려줬고, 그 결과 자동 조회는
 *    물론 수동 '인증 완료 · 홈택스 내역 불러오기'까지 "아직 인증이 완료되지 않았습니다"로 막혔다
 *    (2026-12-10 22:06 IMG_0175, 시트에 22:05 요청 이후 완료 행 없음).
 *    실측(2026-12-10.15, 진짜 v1.0 토큰·미승인 상태로 확인):
 *      · v1.0 logincheck → 네 모양 모두 HTTP 500 "An error has occurred."  (승인 판정에 못 씀)
 *      · v1.0 uternaat32  → HTTP 200 · Status Error · 8801026 · 0행  (미승인은 OK 가 아니다)
 *      · 승인된 세션의 uternaat32 → Status OK + 기장의무·경비율 (21:45 시트 기록)
 *    → 1단계 확인은 전부 **v1.0** 로 되돌린다: 사업장목록 → logincheck → 신고도움(uternaat32).
 *      수동 버튼은 어떤 확인이 실패해도 uternaat32(100P)까지만 확인하고 진행한다.
 *    `.14` 에서 실제로 의미 있었던 것(승인 전 데이터 호출 금지 대신 uternaat32 로 확인,
 *    2단계 판정 보수화·코드 노출)만 남긴다.
 *
 *  🚨 2026-12-10.16 긴급 수정 — 2단계 LoginCheck 중복 호출
 *    실측(22:29:14 인증요청 → 22:29:22 /status → 22:29:24 /check, 틸코 포인트 사용내역 + IMG_0176):
 *      · 22:29:22 /api/comwel/status : LoginCheck 1회(20P) → `authenticated: true` **승인 통과**.
 *      · 22:29:24 /api/comwel/check  : 내부에서 LoginCheck 를 **한 번 더**(20P) 불렀고, 그 두 번째
 *        호출이 같은 토큰을 pending 으로 돌려줘 SelectGeunrojaGyIryeok 을 부르지 못하고 멈췄다.
 *    → 프론트가 승인을 확인하고 이어서 부르는 /check 는 `skipLoginCheck: true` 로 오면
 *      LoginCheck 없이 곧바로 데이터 조회로 간다(수동 버튼 직접 호출만 LoginCheck).
 *      skipLoginCheck 데이터 호출이 미인증/토큰 오류를 내면 그 오류를 그대로 반환한다.
 *
 *  ✅ 2026-12-10.19 — 예상 환급액 보수적 하향
 *    납부세액이 0건(taxPaidTotal === 0)인 조회는 납부세액 상한이 걸리지 않아, 공제 항목만
 *    더한 직원 5명 기준 2,880만~4,943만 원이 그대로 찍혔다(사용자: "큰 금액보다는 낮은 금액으로").
 *    환급은 납부한 세금을 돌려받는 것이므로 납부세액이 확인되지 않으면 근거가 없다.
 *    → 납부세액 미확인 시 ① 근로자 확인 시 1인당 50만~100만 원·최대 500만 원,
 *      ② 인원도 미확인 시 100만~300만 원으로 제한하고, estimation.conservative=true 와
 *      notice("납부세액 미확인으로 보수적 최소 기준을 반영…")를 함께 내려 화면에 표시한다.
 *    납부세액이 확인된 경우(taxPaidTotal > 0)는 기존처럼 납부세액 상한(90%/100%)을 쓴다.
 *
 *  ✅ 2026-12-10.20 — 결과를 "환급 가능 여부 + 대략적 금액 구간"으로
 *    고객 화면에 `약 250만원 ~ 500만원` 같은 끝자리 숫자가 그대로 나오면 신뢰가 떨어지고
 *    금액을 확정한 것처럼 보인다. → estimateRefund 가 계산한 min·max(만원)를 깔끔한 구간으로
 *    묶어 estimation.refundPossible(boolean) · eligibilityLabel("환급 가능성 높음" 등) ·
 *    bracketLabel("300~500만 원")을 함께 내려준다.
 *    · 구간: ~100만 원 미만 = 추가 검토 필요 / 100~300 / 300~500 / 500~1,000 / 1,000~2,000 /
 *      2,000만 원 이상
 *    · 기본은 max 가 속한 구간 하나로 답한다(예: 250~500 → "300~500만 원").
 *      단 min·max 가 두 구간 이상 벌어지면 아래 구간의 시작부터 넓혀 (예: 100~800 → "100~1,000만 원").
 *    · min·max 원값은 그대로 두어 시트의 예상환급 최소·최대 열과 재계산(/api/estimate)에 쓴다.
 *
 *  Runtime rules (2026-12-07/08 live runs, tilko.net point log):
 *  - Cloudflare Workers 는 한 요청에 동시 연결 6개까지만 연다. 17개를 Promise.all 로
 *    쏘면 대부분이 틸코에 닿기 전에 죽는다(12-07 실행: 18건 중 8건만 도달).
 *    → 동시 3개 배치 + 일시 오류 1회 재시도.
 *  - 실패 호출도 과금되는 경로가 있어(로그에 50P 차감 확인), 인증 오류가 반복되면
 *    남은 호출을 중단한다.
 *  - 실패는 더 이상 "모두 실패"로 뭉개지 않고 data.diagnostics 로 그대로 내려준다.
 *
 * Required Worker Secret
 *  - TILKO_API_KEY : Tilko API Key
 */

const TILKO_BASE = "https://api.tilko.net";
/** 한 번의 조회에서 틸코 API 를 부를 수 있는 최대 횟수(Cloudflare subrequest 50 보호) */
const MAX_TILKO_CALLS = 48;
const YEARS_BACK = 5;
const WORKER_VERSION = "2026-12-11.02-admin";

/* ------------------------------------------------------------------ */
/* 담당자 코드 게이트 (2026-12-10.11)                                    */
/*  틸코 포인트는 간편인증 요청·조회 엔드포인트에서 나간다.           */
/*  아무나 주소만 알아도 우리 포인트로 조회할 수 있으면 안 되므로,      */
/*  유효한 담당자 코드가 있을 때만 틸코를 부른다(불일치·누락 = 0건).   */
/*  ⚠ 코드는 **공개 저장소에 두지 않는다**(이 저장소는 public).           */
/*    Cloudflare Secret `STAFF_CODES` 에 JSON 으로 넣는다:               */
/*      {"<코드>":"<담당자명>", ...}  (예: 4~8자 코드 — 저장소에 쓰지 않는다) */
/*    (대소문자 무관). 시크릿이 없으면 게이트는 닫힌 상태(503)다.       */
/* ------------------------------------------------------------------ */
const STAFF_GATED_PATHS = [
  "/api/hometax/auth",
  "/api/hometax/status", // logincheck 20P/회 — 승인 확인 폴링도 막아 둔다
  "/api/hometax/check",
  "/api/comwel/auth",
  "/api/comwel/status", // LoginCheck = 20P/회 — 승인 확인 폴링도 막아 둔다
  "/api/comwel/check"
];

/** 담당자 코드 표(env.STAFF_CODES JSON). 값은 저장소에 남기지 않는다. */
function staffCodesMap(env) {
  const raw = env && env.STAFF_CODES;
  if (!raw) return {};
  try {
    const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
    const out = {};
    for (const [k, v] of Object.entries(parsed || {})) {
      const key = String(k || "").trim().toLowerCase();
      const name = String(v || "").trim();
      if (key && name) out[key] = name;
    }
    return out;
  } catch {
    return {};
  }
}

/** 담당자 코드 → 담당자명(대소문자 무관). 없으면 "" */
function staffNameFor(env, code) {
  const c = String(code || "").trim().toLowerCase();
  if (!c) return "";
  const map = staffCodesMap(env);
  return Object.prototype.hasOwnProperty.call(map, c) ? map[c] : "";
}

/** 헤더(X-Staff-Code) → 본문(staffCode) 순으로 담당자 코드를 꺼낸다 */
async function staffCodeFromRequest(request) {
  const h = request.headers.get("X-Staff-Code");
  if (h && h.trim()) return h.trim();
  try {
    const clone = request.clone();
    const body = await clone.json();
    return String((body && body.staffCode) || "").trim();
  } catch {
    return "";
  }
}

/** 성공: { ok: true, staffName } / 실패: { ok: false, response } */
async function staffGate(request, env) {
  if (!Object.keys(staffCodesMap(env)).length) {
    return {
      ok: false,
      response: json(
        {
          ok: false,
          code: "STAFF_CODE_NOT_CONFIGURED",
          message: "담당자 코드가 설정되지 않아 조회를 시작할 수 없습니다. 관리자에게 문의해 주세요."
        },
        503
      )
    };
  }
  const given = await staffCodeFromRequest(request);
  if (!given) {
    return {
      ok: false,
      response: json(
        { ok: false, code: "STAFF_CODE_REQUIRED", message: "담당자 코드를 입력해 주세요. 담당자 코드가 있어야 조회(간편인증)가 진행됩니다." },
        403
      )
    };
  }
  const staffName = staffNameFor(env, given);
  if (!staffName) {
    return {
      ok: false,
      response: json(
        { ok: false, code: "STAFF_CODE_INVALID", message: "담당자 코드가 올바르지 않습니다. 코드를 확인한 뒤 다시 시도해 주세요." },
        403
      )
    };
  }
  return { ok: true, staffName };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    }
  });
}

/* ------------------------------------------------------------------ */
/* crypto helpers (Tilko: AES-128-CBC / IV 0x00*16, RSA PKCS#1 v1.5)  */
/* ------------------------------------------------------------------ */

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function parseDerLength(bytes, offset) {
  let len = bytes[offset];
  if (len < 0x80) return { len, next: offset + 1 };
  const numBytes = len & 0x7f;
  len = 0;
  for (let i = 0; i < numBytes; i++) len = (len << 8) | bytes[offset + 1 + i];
  return { len, next: offset + 1 + numBytes };
}

function extractRsaPublicKey(spkiB64) {
  const der = b64ToBytes(spkiB64);
  function readModExp(buf, start) {
    if (buf[start] !== 0x30) return null;
    const seq = parseDerLength(buf, start + 1);
    let p = seq.next;
    if (buf[p] === 0x02) {
      const mLen = parseDerLength(buf, p + 1);
      const nBytes = buf.slice(mLen.next, mLen.next + mLen.len);
      p = mLen.next + mLen.len;
      if (buf[p] === 0x02) {
        const eLen = parseDerLength(buf, p + 1);
        const eBytes = buf.slice(eLen.next, eLen.next + eLen.len);
        return { nBytes, eBytes };
      }
    }
    return null;
  }

  let direct = readModExp(der, 0);
  if (!direct) {
    for (let i = 0; i < der.length - 4; i++) {
      if (der[i] === 0x03) {
        const bLen = parseDerLength(der, i + 1);
        if (der[bLen.next] === 0x00 && der[bLen.next + 1] === 0x30) {
          direct = readModExp(der, bLen.next + 1);
          if (direct) break;
        }
      }
    }
  }
  if (!direct) throw new Error("Failed to parse RSA public key");

  const toBigInt = (arr) => {
    let hex = "";
    for (const b of arr) hex += b.toString(16).padStart(2, "0");
    return BigInt("0x" + (hex || "0"));
  };
  const keySize = direct.nBytes[0] === 0 ? direct.nBytes.length - 1 : direct.nBytes.length;
  return { n: toBigInt(direct.nBytes), e: toBigInt(direct.eBytes), k: keySize };
}

function modPow(base, exp, mod) {
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

function rsaEncryptPkcs1v15(dataBytes, spkiB64) {
  const { n, e, k } = extractRsaPublicKey(spkiB64);
  if (dataBytes.length > k - 11) throw new Error("Data too long for RSA block");
  const psLen = k - dataBytes.length - 3;
  const ps = new Uint8Array(psLen);
  crypto.getRandomValues(ps);
  for (let i = 0; i < psLen; i++) while (ps[i] === 0) ps[i] = crypto.getRandomValues(new Uint8Array(1))[0];
  const em = new Uint8Array(k);
  em[0] = 0x00;
  em[1] = 0x02;
  em.set(ps, 2);
  em[2 + psLen] = 0x00;
  em.set(dataBytes, 3 + psLen);

  let hex = "";
  for (const b of em) hex += b.toString(16).padStart(2, "0");
  const c = modPow(BigInt("0x" + hex), e, n);
  const cHex = c.toString(16).padStart(k * 2, "0");
  const out = new Uint8Array(k);
  for (let i = 0; i < k; i++) out[i] = parseInt(cHex.slice(i * 2, i * 2 + 2), 16);
  return bytesToB64(out);
}

async function aesEncrypt(plainText, aesKeyBytes) {
  const iv = new Uint8Array(16);
  const key = await crypto.subtle.importKey("raw", aesKeyBytes, { name: "AES-CBC" }, false, ["encrypt"]);
  const encoded = new TextEncoder().encode(plainText || "");
  const cipher = await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key, encoded);
  return bytesToB64(new Uint8Array(cipher));
}

async function getTilkoPublicKey(apiKey) {
  const res = await fetch(`${TILKO_BASE}/api/Auth/GetPublicKey?APIkey=${encodeURIComponent(apiKey)}`);
  const data = await res.json();
  if (data.Status !== "OK" || !data.PublicKey) throw new Error(data.Message || "Tilko PublicKey lookup failed");
  return data.PublicKey;
}

async function encryptFields(obj, aesKey) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined && v !== null && v !== "") out[k] = await aesEncrypt(String(v), aesKey);
  }
  return out;
}

async function callTilko(apiKey, path, payloadBuilder) {
  const pubKey = await getTilkoPublicKey(apiKey);
  const aesKey = crypto.getRandomValues(new Uint8Array(16));
  const encKey = rsaEncryptPkcs1v15(aesKey, pubKey);
  const payload = await payloadBuilder(aesKey);

  const res = await fetch(`${TILKO_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "API-KEY": apiKey, "ENC-KEY": encKey },
    body: JSON.stringify(payload)
  });
  const text = await res.text();
  try {
    return { ...JSON.parse(text), _http: res.status };
  } catch {
    return { Status: "ERROR", Message: `HTTP ${res.status}`, _http: res.status, _raw: text.slice(0, 200) };
  }
}

/* ------------------------------------------------------------------ */
/* Tilko session: 공개키 RSA 작업과 AES 키를 요청당 1회만 준비해 재사용        */
/* ------------------------------------------------------------------ */

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let _pubKeyCache = { key: null, at: 0 };

async function getPublicKeyCached(apiKey) {
  const now = Date.now();
  if (_pubKeyCache.key && _pubKeyCache.apiKey === apiKey && now - _pubKeyCache.at < 10 * 60 * 1000) {
    return _pubKeyCache.key;
  }
  const key = await getTilkoPublicKey(apiKey);
  _pubKeyCache = { key, apiKey, at: now };
  return key;
}

/** 요청 1건용 세션: RSA 공개키 1회 조회, AES 키 1개, ENC-KEY 1회 생성, 암호문 캐시 */
async function createTilkoSession(apiKey) {
  const pubKey = await getPublicKeyCached(apiKey);
  const aesKey = crypto.getRandomValues(new Uint8Array(16));
  const encKey = rsaEncryptPkcs1v15(aesKey, pubKey);
  const cache = new Map();
  const encOne = async (value) => {
    const s = String(value);
    if (cache.has(s)) return cache.get(s);
    const v = await aesEncrypt(s, aesKey);
    cache.set(s, v);
    return v;
  };
  const encAll = async (obj) => {
    const out = {};
    if (!obj) return out;
    for (const [k, v] of Object.entries(obj)) {
      if (v !== undefined && v !== null && v !== "") out[k] = await encOne(v);
    }
    return out;
  };
  return { apiKey, encKey, encOne, encAll, calls: 0 };
}

async function sendTilko(session, path, payload) {
  // 한 번의 조회에서 틸코를 너무 많이 부르면 Cloudflare 동시·총 호출 한도에 걸린다.
  // (무료 플랜 subrequest 50) → 예산을 넘으면 그 조회는 건너뛰고 사유를 남긴다.
  if (session && typeof session.calls === "number") {
    if (session.calls >= MAX_TILKO_CALLS) {
      return { Status: "SKIPPED", Message: "한 번에 부를 수 있는 조회 수(한도)에 도달해 이 항목은 생략했습니다.", _path: path, _budget: true };
    }
    session.calls += 1;
  }
  const res = await fetch(`${TILKO_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "API-KEY": session.apiKey, "ENC-KEY": session.encKey },
    body: JSON.stringify(payload)
  });
  const text = await res.text();
  try {
    return { ...JSON.parse(text), _http: res.status, _path: path };
  } catch {
    return { Status: "ERROR", Message: `HTTP ${res.status}`, _http: res.status, _path: path, _raw: text.slice(0, 200) };
  }
}

/** 인증 응답에서 Token/CxId/TxId/ReqTxId 를 대소문자 무관하게 꺼낸다 */
function normalizeAuth(node, depth = 0) {
  if (!node || typeof node !== "object" || depth > 3) return null;
  const lower = {};
  for (const [k, v] of Object.entries(node)) lower[k.toLowerCase()] = v;
  const pick = (...names) => {
    for (const n of names) {
      const v = lower[n.toLowerCase()];
      if (typeof v === "string" && v) return v;
    }
    return null;
  };
  const token = pick("Token", "authToken");
  if (token) {
    return {
      Token: token,
      CxId: pick("CxId"),
      TxId: pick("TxId"),
      ReqTxId: pick("ReqTxId"),
      PrivateAuthType: pick("PrivateAuthType"),
      AuthUrl: pick("AuthUrl", "Url"),
      raw: undefined
    };
  }
  for (const v of Object.values(node)) {
    const found = normalizeAuth(v, depth + 1);
    if (found) return found;
  }
  return null;
}

/** 홈택스 응답 하나를 ok / pending(미승인·미인증) / error / unknown 으로 분류 */
function classifyAuthRes(res) {
  if (!res) return "unknown";
  const msg = String(res.TargetMessage || res.Message || "");
  if (res.Status === "OK") {
    if (res.Result === false || res.Result === "false") return "pending";
    return "ok";
  }
  if (/인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|토큰 검증 실패|세션이 만료|인증을 완료/.test(msg)) return "pending";
  if (res.Status === "Error" && res._http === 200) return "error";
  return "unknown";
}

const digits = (v) => String(v || "").replace(/[^0-9]/g, "");

/**
 * 종합소득세 납부서 보완 조회에 쓸 주민등록번호(13자리).
 *  프론트(liveSession)는 identityNumber·juminFormatted 두 이름으로 보내고, 예전 화면은 jumin 을 쓴다.
 *  어느 이름으로 와도 13자리로 정규화해 돌려주고, 아니면 빈 문자열(사업자번호 10자리와 구분).
 */
function identityNumberOf(body) {
  if (!body || typeof body !== "object") return "";
  const candidates = [body.identityNumber, body.jumin, body.juminNumber, body.juminFormatted, body.residentNumber];
  for (const c of candidates) {
    const d = digits(c);
    if (d.length === 13) return d;
  }
  return "";
}

/** 개인 인증 필드 (v1.0 은 최상위 평면, v2.0 LoginCheck 는 Auth 객체 안) */
async function authPayload(body, aesKey) {
  return {
    CxId: body.cxId,
    PrivateAuthType: String(body.authType ?? "0"),
    ReqTxId: body.reqTxId,
    Token: body.token,
    TxId: body.txId,
    ...(await encryptFields(
      {
        UserName: body.userName,
        BirthDate: digits(body.birthDate),
        UserCellphoneNumber: digits(body.phone)
      },
      aesKey
    ))
  };
}

/** 세션을 재사용하는 v1.0 평면 payload (인증 필드 + 추가 평문/암호화 필드) */
async function flatAuthPayload(session, body, extraPlain, extraEnc, opts = {}) {
  // 휴대폰 필드 이름은 문서·API 에 따라 `UserCellphoneNumber`(표기 정본) 또는
  // `UserCellphone`(데모 HTML 의 input id) 로 갈린다. 호출부가 명시한다.
  const phoneMode = opts.phoneFields || "number";
  const ident = await session.encAll({
    UserName: body.userName,
    BirthDate: digits(body.birthDate)
  });
  if (phoneMode === "alias" || phoneMode === "both") ident.UserCellphone = await session.encOne(digits(body.phone));
  if (phoneMode === "number" || phoneMode === "both") ident.UserCellphoneNumber = await session.encOne(digits(body.phone));
  return {
    CxId: body.cxId,
    PrivateAuthType: String(body.authType ?? "0"),
    ReqTxId: body.reqTxId,
    Token: body.token,
    TxId: body.txId,
    ...ident,
    ...(extraPlain || {}),
    ...(await session.encAll(extraEnc))
  };
}

/**
 * 홈택스 인증계열(mybusinessregistrations2·logincheck·uternaat32)의 정본 규격.
 * 요청 본문이 { Auth: {…}, … } 로 감싸지고, Auth 안에서 암호화되는 것은
 * UserName·BirthDate·UserCellphoneNumber 뿐이다(토큰·CxId·TxId·ReqTxId·PrivateAuthType 평문).
 * 2026-12-10.9: 평면으로 보내면 오류 없이 빈 결과가 와서 사업장 목록이 0건으로 보였다.
 */
async function authObjectPayload(session, body, extraPlain, extraEnc, opts = {}) {
  // 휴대폰 필드 이름: 문서 표기는 `UserCellphone`, 계정·API에 따라 `UserCellphoneNumber` 만 통한다.
  // "alias" | "number" | "both" 로 명시해 보낸다(두 필드를 다 보내면 STRICT 한 API는 8801026).
  const phoneMode = opts.phoneFields || (opts.phoneAlias ? "both" : "number");
  const ident = await session.encAll({
    UserName: body.userName,
    BirthDate: digits(body.birthDate)
  });
  if (phoneMode === "alias" || phoneMode === "both") ident.UserCellphone = await session.encOne(digits(body.phone));
  if (phoneMode === "number" || phoneMode === "both") ident.UserCellphoneNumber = await session.encOne(digits(body.phone));
  return {
    Auth: {
      ...ident,
      ...plainFields({
        CxId: body.cxId,
        PrivateAuthType: String(body.authType ?? "0"),
        ReqTxId: body.reqTxId,
        Token: body.token,
        TxId: body.txId
      })
    },
    ...(extraPlain || {}),
    ...(await session.encAll(extraEnc))
  };
}

/* ------------------------------------------------------------------ */
/* response normalisation helpers                                      */
/* ------------------------------------------------------------------ */

const toNum = (v) => {
  if (typeof v === "number") return v;
  if (typeof v !== "string") return null;
  const cleaned = v.replace(/[^0-9.-]/g, "");
  if (!cleaned || cleaned === "-" || cleaned === ".") return null;
  const n = Number(cleaned);
  return Number.isFinite(n) ? n : null;
};

/** 트리 어디에 있든 첫 배열(사업장/세금계산서 목록 등)을 찾는다 */
function findArray(node, depth = 0) {
  if (!node || depth > 5) return null;
  if (Array.isArray(node)) return node.filter((x) => x && typeof x === "object");
  if (typeof node !== "object") return null;
  const preferred = ["Result", "ResultData", "ResultList", "List", "list", "Data", "data", "Rows", "rows"];
  for (const k of preferred) {
    if (node[k]) {
      const found = findArray(node[k], depth + 1);
      if (found && found.length) return found;
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (Array.isArray(v) && v.length && typeof v[0] === "object") return v;
  }
  for (const v of Object.values(node)) {
    const found = findArray(v, depth + 1);
    if (found && found.length) return found;
  }
  return null;
}

/** 배열 안에서 금액으로 보이는 필드를 합산 */
function sumAmount(rows, keys) {
  if (!Array.isArray(rows) || !rows.length) return 0;
  const lowered = (s) => s.toLowerCase();
  const want = keys.map(lowered);
  let keyFound = null;
  for (const wantKey of want) {
    for (const row of rows) {
      for (const k of Object.keys(row)) {
        if (lowered(k) === wantKey) {
          keyFound = k;
          break;
        }
      }
      if (keyFound) break;
    }
    if (keyFound) break;
  }
  if (!keyFound) {
    // fallback: name contains amount-ish token
    const rx = /(total|sum|amt|amount|price|gonggeub|hapgye|value)/i;
    outer: for (const row of rows) {
      for (const k of Object.keys(row)) {
        if (rx.test(k) && toNum(row[k]) !== null && toNum(row[k]) !== 0) {
          keyFound = k;
          break outer;
        }
      }
    }
  }
  if (!keyFound) return 0;
  return rows.reduce((acc, row) => acc + (toNum(row[keyFound]) || 0), 0);
}

function hasPdf(node, depth = 0) {
  if (!node || depth > 6) return false;
  if (typeof node === "string") return false;
  if (typeof node !== "object") return false;
  for (const [k, v] of Object.entries(node)) {
    if (/^(BinaryData|PdfData|resultBase64Pdf|ResultBase64Pdf|Pdf)$/i.test(k) && typeof v === "string" && v.length > 500) return true;
    if (hasPdf(v, depth + 1)) return true;
  }
  return false;
}

/** 행(row)에서 키 대소문자·표기 차이를 무시하고 첫 값을 꺼낸다 */
function pickCI(row, names) {
  if (!row || typeof row !== "object") return null;
  const map = {};
  for (const [k, v] of Object.entries(row)) map[String(k).toLowerCase()] = v;
  for (const n of names) {
    const v = map[String(n).toLowerCase()];
    if (v === undefined || v === null) continue;
    if (typeof v === "object") continue;
    const s = String(v).trim();
    if (s) return s;
  }
  return null;
}

/** 값이 {Code, Name} 처럼 객체로 와도 사람이 읽는 문자열로 만든다 (txprStatNm 등) */
function textOf(v) {
  if (v === undefined || v === null) return null;
  if (typeof v === "string" || typeof v === "number") {
    const s = String(v).trim();
    return s || null;
  }
  if (typeof v === "object") {
    for (const k of ["Name", "name", "NM", "nm", "Value", "value", "Text", "text", "Code", "code", "Cd", "cd"]) {
      const s = textOf(v[k]);
      if (s) return s;
    }
  }
  return null;
}

/** 날짜 문자열(2021-03-31 / 20210331 / 2021.03.31)을 YYYY-MM-DD 로 */
function dateText(v) {
  const s = textOf(v);
  if (!s) return null;
  const m = s.match(/(\d{4})\s*[-.\/]?\s*(\d{2})\s*[-.\/]?\s*(\d{2})/);
  return m ? `${m[1]}-${m[2]}-${m[3]}` : null;
}

const BIZ_STATUS_KEYS = ["txprStatNm", "txprStat", "txprStatCd", "statusValue", "status", "bmanStatNm", "사업자상태", "사업상태"];
const BIZ_CLOSE_DATE_KEYS = ["cfbDt", "clsDt", "clsbzDt", "clsbzDtlDt", "clsDate", "clsDe", "endDt", "bizEndDt", "closeDt", "폐업일자", "폐업일"];
const BIZ_OPEN_DATE_KEYS = ["txprDscmDt", "txprDscmDe", "bmanRgtDt", "openDt", "개업일자", "등록일자"];

function firstByKey(b, names, parse) {
  const lower = {};
  for (const k of Object.keys(b || {})) lower[k.toLowerCase()] = k;
  for (const n of names) {
    const real = lower[String(n).toLowerCase()];
    if (!real) continue;
    const val = parse(b[real]);
    if (val) return val;
  }
  return null;
}

function firstByPattern(b, re, parse) {
  for (const [k, v] of Object.entries(b || {})) {
    if (!re.test(k)) continue;
    const val = parse(v);
    if (val) return val;
  }
  return null;
}

/**
 * 사업자 상태(계속/휴업/폐업)·폐업일·개업일 추출.
 * 2026-12-09: txprStatNm 은 문자열이 아니라 {Code, Name} 객체로 오고, pickCI 가 객체를
 * 걸러내 상태가 늘 비어 있었다. 폐업 사업장도 경정청구 대상이라 시트에 상태를 남긴다.
 */
function bizStatusFields(b) {
  const empty = { bizStatus: null, bizStatusCode: null, bizStatusRaw: null, bizStatusDetail: null, bizClosed: null, bizClosedDate: null, openDate: null };
  if (!b || typeof b !== "object") return empty;

  let status = null;
  let statusKey = null;
  const lower = {};
  for (const k of Object.keys(b)) lower[k.toLowerCase()] = k;
  for (const n of BIZ_STATUS_KEYS) {
    const real = lower[n.toLowerCase()];
    if (!real) continue;
    const s = textOf(b[real]);
    if (!s) continue;
    status = s;
    statusKey = real;
    break;
  }
  // 키 이름이 예상과 달라도 값에 계속/휴업/폐업이 들어 있으면 상태로 본다.
  if (!status) {
    for (const [k, v] of Object.entries(b)) {
      const s = textOf(v);
      if (s && s.length <= 20 && /(계속사업자|휴업자?|폐업자?)/.test(s)) {
        status = s;
        statusKey = k;
        break;
      }
    }
  }

  const rawVal = statusKey ? b[statusKey] : null;
  const codeVal = rawVal && typeof rawVal === "object"
    ? textOf({ Code: rawVal.Code ?? rawVal.code ?? rawVal.Cd ?? rawVal.cd })
    : null;
  const closed = status ? /폐업/.test(status) : null;
  const closedDate = closed
    ? (firstByKey(b, BIZ_CLOSE_DATE_KEYS, dateText) || firstByPattern(b, /(cls|close|clsbz|enddt|endde)/i, dateText))
    : null;
  const openDate = firstByKey(b, BIZ_OPEN_DATE_KEYS, dateText) || firstByPattern(b, /(dscmdt|dscmde|opendt)/i, dateText);

  // 필드 이름이 예상 밖이어도(예: cfbDt) 상태·폐업과 관련된 값을 원문으로 남겨 둔다.
  const parts = [];
  for (const [k, v] of Object.entries(b)) {
    if (!/(stat|cls|close|end|dscm|cfb|open|rgt)/i.test(k)) continue;
    const s = textOf(v);
    if (!s || s.length > 40) continue;
    parts.push(k + "=" + s);
  }

  return {
    bizStatus: status || null,
    bizStatusCode: codeVal || null,
    bizStatusRaw: rawVal && typeof rawVal === "object" ? JSON.stringify(rawVal).slice(0, 200) : (rawVal ? String(rawVal).slice(0, 200) : null),
    bizStatusDetail: parts.join(" / ").slice(0, 300) || null,
    bizClosed: closed,
    bizClosedDate: closedDate || null,
    openDate: openDate || null
  };
}

/**
 * 사업장(내 사업자등록정보) 응답 정리.
 * 2026-12-09: v1.0 응답은 v2.0 문서 표기(txprNm 등)와 키 이름/대소문자가 달라
 * 기존 매핑이 전부 걸러져 목록이 0건으로 보였다("(등록된 사업장 없음)"의 원인).
 * 별칭 + 대소문자 무시 + 최후의 일반 키 추정으로 견디게 한다.
 */
function summarizeBiz(bizRes) {
  const list = findArray(bizRes) || [];
  const mapped = list
    .map((b) => {
      let bizName = pickCI(b, ["txprNm", "txprnm", "fnm", "sgngNm", "snm", "bizName", "상호", "상호명", "법인명", "사업장명"]);
      let bizNo = pickCI(b, ["txprDscmNoEncCntn", "txprDscmNo", "txprNo", "tin", "bizNo", "사업자등록번호", "사업자번호"]);
      // 예상 밖 필드명이면 값 모양으로 이름/번호를 한 번 더 찾는다.
      if (!bizName || !bizNo) {
        for (const [k, v] of Object.entries(b)) {
          if (typeof v !== "string" || !v.trim()) continue;
          if (!bizNo && digits(v).length === 10 && /(no|num|번호)/i.test(k)) bizNo = v;
          if (!bizName && /(nm$|name|상호|법인명)/i.test(k) && v.trim().length < 60) bizName = v;
        }
      }
      if (bizNo) bizNo = digits(bizNo) || bizNo;
      const st = bizStatusFields(b);
      return {
        bizName: bizName || null,
        bizNo: bizNo || null,
        owner: pickCI(b, ["rprsTxprNm", "대표자명", "대표자"]),
        bizType: pickCI(b, ["bmanClNm", "업태", "업종"]),
        status: st.bizStatus || pickCI(b, ["statusValue"]),
        ...st,
        addr: pickCI(b, ["roadAdr", "ldAdr", "roadBscAdr", "주소", "사업장주소"])
      };
    })
    .filter((b) => b.bizName || b.bizNo);

  const primary = mapped[0] || {};
  return {
    bizName: primary.bizName || null,
    bizNo: primary.bizNo || null,
    bizType: primary.bizType || null,
    addr: primary.addr || null,
    bizStatus: primary.bizStatus || null,
    bizStatusCode: primary.bizStatusCode || null,
    bizStatusDetail: primary.bizStatusDetail || null,
    bizClosed: primary.bizClosed ?? null,
    bizClosedDate: primary.bizClosedDate || null,
    openDate: primary.openDate || null,
    bizCount: mapped.length,
    rawCount: list.length,
    allBiz: mapped
  };
}

/** 홈택스 목록이 비었을 때: 사용자가 입력한 사업자번호를 그대로 사업장으로 쓴다 */
function bizSummaryFromInput(bizNo, rawCount = 0) {
  const d = digits(bizNo);
  return {
    bizName: null,
    bizNo: d || null,
    bizType: null,
    addr: null,
    bizStatus: null,
    bizClosed: null,
    bizClosedDate: null,
    // 홈택스 사업장 목록은 현재 사업장만 나온다. 폐업 사업장 번호를 직접 넣은 경우가 대부분이라
    // "폐업"으로 단정하지 않고 미확인으로 남긴 뒤 시트에서 담당자가 확인한다.
    bizStatusNote: "홈택스 사업장 목록에 없음(폐업 사업장은 목록에 나오지 않음) · 사업자 상태 미확인",
    bizCount: 0,
    rawCount,
    allBiz: [],
    source: "input"
  };
}

/* ------------------------------------------------------------------ */
/* 홈택스 수집                                                          */
/* ------------------------------------------------------------------ */

function emptyYear(n) {
  return { year: n, sales: 0, purchases: 0, salesCount: 0, purchaseCount: 0, cashSales: 0, cashPurchase: 0 };
}

/* ---------- 날짜·금액 파싱 도우미 (2026-12-10.9) ---------- */

const pad2 = (n) => String(n).padStart(2, "0");
function ymd(date) {
  return `${date.getFullYear()}${pad2(date.getMonth() + 1)}${pad2(date.getDate())}`;
}
/** 한 해 범위(yyyyMMdd). 종료일은 **오늘을 넘지 않는다**.
 * 2026-12-10.9 는 2026년에 `20261231`(미래 날짜)을 보내 홈택스가 요청을 거부했다(과금 0P).
 * 2026-12-10.11: 사업자번호가 있는 조회의 기간 상한은 365일이다(데모 문서). 2024년처럼 윤년이면
 * 0101~1231 이 366일이 되어 그 해 창만 거부된다 — 시작일에서 364일까지만 잘라 365일을 넘기지 않는다.
 */
const MAX_SPAN_DAYS = 364;
function yearSpan(year, today = ymd(new Date())) {
  const start = `${year}0101`;
  let end = `${year}1231`;
  if (end > today) end = today;
  if (end < start) return null; // 아직 오지 않은 해
  if (spanDays(start, end) > MAX_SPAN_DAYS) end = ymd(addDays(start, MAX_SPAN_DAYS));
  return { StartDate: start, EndDate: end };
}
/** 두 날짜(yyyyMMdd) 사이 일수 */
function spanDays(a, b) {
  const p = (v) => Date.UTC(Number(v.slice(0, 4)), Number(v.slice(4, 6)) - 1, Number(v.slice(6, 8)));
  return Math.round((p(b) - p(a)) / 86400000);
}
/** yyyyMMdd 에 일수를 더한다 */
function addDays(ymdText, days) {
  const p = (v) => Date.UTC(Number(v.slice(0, 4)), Number(v.slice(4, 6)) - 1, Number(v.slice(6, 8)));
  return new Date(p(ymdText) + days * 86400000);
}
/** 기간을 절반으로 나눈다(각 조각은 최소 하루) */
function splitSpan(span) {
  const p = (v) => Date.UTC(Number(v.slice(0, 4)), Number(v.slice(4, 6)) - 1, Number(v.slice(6, 8)));
  const mid = (p(span.StartDate) + p(span.EndDate)) / 2;
  const fmt = (t) => ymd(new Date(t));
  return [
    { StartDate: span.StartDate, EndDate: fmt(mid) },
    { StartDate: fmt(mid + 86400000), EndDate: span.EndDate }
  ];
}

function lowerMap(row) {
  const m = {};
  if (!row || typeof row !== "object") return m;
  for (const [k, v] of Object.entries(row)) m[String(k).toLowerCase()] = v;
  return m;
}

/** rows 에 실제로 존재하는 첫 금액 키를 찾아 { key, maps } 를 돌려준다 */
function amountKeyOf(rows, keys) {
  if (!Array.isArray(rows) || !rows.length) return { key: null, maps: [] };
  const maps = rows.map(lowerMap);
  for (const k of keys) {
    const kl = String(k).toLowerCase();
    if (maps.some((m) => kl in m)) return { key: kl, maps };
  }
  return { key: null, maps };
}

/** 지정한 필드 우선순위대로 금액을 합산한다(추측 키 대신 실제 키만 사용) */
function sumByKey(rows, keys) {
  const { key, maps } = amountKeyOf(rows, keys);
  if (!key) return { total: 0, key: null };
  return { total: maps.reduce((a, m) => a + (toNum(m[key]) || 0), 0), key };
}

/** 행에서 연도(YYYY)를 뽑는다 — 날짜 필드 우선, 없으면 null */
function yearOfRow(map, keys) {
  for (const k of keys) {
    const v = map[String(k).toLowerCase()];
    if (v === undefined || v === null) continue;
    const m = String(v).match(/(19|20)\d{2}/);
    if (m) return Number(m[0]);
  }
  return null;
}

/** rows 를 연도별로 나눠 금액을 합산한다(날짜 필드로 귀속 연도를 정한다) */function sumByYear(rows, amountKeys, dateKeys, fallbackYear) {
  const { key, maps } = amountKeyOf(rows, amountKeys);
  const byYear = new Map();
  if (!key) return { byYear, key: null, orphan: 0 };
  let orphan = 0;
  for (const map of maps) {
    const y = yearOfRow(map, dateKeys) || fallbackYear || null;
    const v = toNum(map[key]) || 0;
    if (!y) {
      orphan += v;
      continue;
    }
    byYear.set(y, (byYear.get(y) || 0) + v);
  }
  return { byYear, key, orphan };
}

/** 한 해 단위 호출의 결과에서 다른 해 행을 걸러낸다(날짜가 없으면 그대로 둔다) */function filterByYear(rows, dateKeys, year) {
  if (!Array.isArray(rows) || !rows.length) return rows || [];
  let dated = 0;
  const years = rows.map((r) => {
    const y = yearOfRow(lowerMap(r), dateKeys);
    if (y) dated += 1;
    return y;
  });
  if (!dated) return rows;
  return rows.filter((r, i) => years[i] === null || years[i] === year);
}

/** 행을 연도별로 세어 본다(날짜 필드 기준). 날짜가 없는 행은 orphan 으로 돌려준다. */
function countByYear(rows, dateKeys) {
  const byYear = new Map();
  let orphan = 0;
  for (const r of rows || []) {
    const y = yearOfRow(lowerMap(r), dateKeys);
    if (!y) {
      orphan += 1;
      continue;
    }
    byYear.set(y, (byYear.get(y) || 0) + 1);
  }
  return { byYear, orphan };
}

/**
 * 창(연도)별로 받은 행을 그 해로 귀속해 합산한다.
 * 날짜 필드가 비어 있는 행이 섞여도(예: 납부서의 rtnDt 누락) 창의 연도로 계산한다.
 */
function sumWindowsByYear(group, amountKeys, dateKeys) {
  const byYear = new Map();
  if (!group || !(group.rowsByYear instanceof Map)) {
    const rows = rowsOf(group && group.res);
    const one = sumByYear(rows, amountKeys, dateKeys);
    return one;
  }
  let key = null;
  for (const [year, rows] of group.rowsByYear) {
    const { key: k, maps } = amountKeyOf(rows, amountKeys);
    if (k) key = key || k;
    if (!k) continue;
    for (const m of maps) {
      const y = yearOfRow(m, dateKeys) || year;
      const v = toNum(m[k]) || 0;
      byYear.set(y, (byYear.get(y) || 0) + v);
    }
  }
  return { byYear, key, orphan: 0 };
}

/**
 * 같은 과세기간에 신고서가 여러 장(정기 + 수정·경정신고)이면 '가장 나중에 접수된 행'만 남긴다.
 * 전부 더하면 수정신고분이 두 번 잡혀 매출이 부풀려진다.
 */
function keepLatestPerPeriod(rows, periodKeys, dateKeys) {
  if (!Array.isArray(rows) || rows.length < 2) return rows || [];
  const best = new Map();
  let seq = 0;
  for (const row of rows) {
    const m = lowerMap(row);
    let key = "";
    for (const k of periodKeys) {
      const v = m[String(k).toLowerCase()];
      if (v !== undefined && v !== null && v !== "") key += String(v) + "|";
    }
    if (!key) key = "__row" + seq++;
    let stamp = "";
    for (const k of dateKeys) {
      const v = m[String(k).toLowerCase()];
      if (v !== undefined && v !== null && v !== "") stamp = String(v);
    }
    const prev = best.get(key);
    if (!prev || stamp >= prev.stamp) best.set(key, { stamp, row });
  }
  return [...best.values()].map((x) => x.row);
}

/** 응답 트리 어디에 있든 해당 이름의 노드를 찾는다(SessionMap·bmanIcmKndInqrList 등) */
function pickDeep(node, name, depth = 0) {
  if (!node || typeof node !== "object" || depth > 6) return null;
  for (const [k, v] of Object.entries(node)) {
    if (String(k).toLowerCase() === String(name).toLowerCase()) return v;
  }
  for (const v of Object.values(node)) {
    const found = pickDeep(v, name, depth + 1);
    if (found) return found;
  }
  return null;
}

/* 금액 필드 — 홈택스 응답의 실제 키(대소문자 무시) */
const ETAX_AMT_KEYS = ["TotaAmt", "SumTxamt", "WTotaAmt", "SumSplCft", "TotalAmount", "SumAmount"];
const CASH_AMT_KEYS = ["TotaTrsAmt", "SumAmount", "SplCft"];
const NAPBU_AMT_KEYS = ["OgntxSbtrPmtTxamt", "OgntxSbtrScpmTxamt", "NapBuAmt", "NapBuGeumAk", "TaxAmt", "TotalAmount"];
const VAT_BASE_KEYS = ["StasAmt"]; // 부가세 신고서의 공급가액(=과세표준)

/**
 * 홈택스 수집 계획 — 수집 항목 하나가 여러 '기간 창(span)'을 가진다.
 *  2026-12-10.10 실테스트(FR-261210-2234) 원인: 5년치를 **한 번에** StartDate/EndDate 로 보내자
 *  틸코가 과금 전 단계에서 요청을 거부했다(16건 전부 0P). 데모 문서(UTERNAAZ110 JongHabSoDeugSe
 *  NapBu)에도 "사업자번호가 있으면 검색기간은 365일"이라 적혀 있다.
 *  → 납부서·부가세 신고서·현금영수증·전자세금계산서를 **연도별(1년 이내)**로 나눠 부른다.
 *    연도별로 나누면 연도 귀속도 행 날짜 필드에 기대지 않고 정확해진다.
 */
function buildHometaxPlan(nowYear, years, opts = {}) {
  const base = "/api/v1.0/hometaxsimpleauth";
  const today = ymd(new Date());
  const spans = years.map((y) => ({ year: y, span: yearSpan(y, today) })).filter((x) => x.span);
  const plan = [
    // 신고도움: Auth 객체 규격. Year 는 최상위 평문(1년치). 1회.
    { key: "help", label: "종합소득세 신고도움", path: `${base}/uternaat32`, auth: "object", noBiz: true, plain: { Year: String(nowYear - 1) } },
    // 부가세 신고서: 기간형(≤365일 연도 창). 배달·카드 매출 위주 업종의 유일한 연매출 근거.
    { key: "vatReturn", label: "부가가치세 신고서", path: `${base}/uternaaz110/bugagachise/singo`, spans },
    // 납부서 3종: BusinessNumber(암호문) + StartDate/EndDate(평문).
    { key: "napbuIncome", label: "종합소득세 납부서", path: `${base}/uternaaz110/jonghabsodeugse/napbu`, spans },
    { key: "napbuVat", label: "부가가치세 납부서", path: `${base}/uternaaz110/bugagachise/napbu`, spans },
    { key: "napbuWht", label: "원천세 납부서", path: `${base}/uternaaz111/woncheonse/napbu`, spans },
    // 아래 4개는 **기간도 귀속연도도 받지 않는다**(실으면 8801026·0P, 2026-12-10.11 실측).
    // 인증 필드(현금영수증은 사업자번호까지)만 보내고 기본 조회창(최근 90일) 결과를 쓴다.
    { key: "cashSales", label: "현금영수증 매출", path: `${base}/utecrcb013`, noDates: true },
    { key: "cashPurchase", label: "현금영수증 매입", path: `${base}/utecrcb005`, noDates: true },
    { key: "sales", label: "전자세금계산서 매출", path: `${base}/uteetbda01/maechul`, noBiz: true, noDates: true },
    { key: "purchase", label: "전자세금계산서 매입", path: `${base}/uteetbda01/maeib`, noBiz: true, noDates: true },
    { key: "payroll", label: "지급명세서 제출내역", path: `${base}/atesfzaa001r04/myeongseseo/list`, optional: true }
  ];

  // ── 비공개 정밀 수집(detailMode) 전용 ─────────────────────────────────
  //  종합소득세 신고서(UTERNAAZ110/JongHabSoDeugSe/SinGo)를 **주민등록번호 13자리** 축으로
  //  연도별(365일 창) 5년치 조회한다. 개인사업자의 종소세는 사업자번호 축이면 0건이 흔하고
  //  주민번호 축에서 잡힌다(납부서 보완 조회와 같은 이유 — 2026-12-10.18 실측).
  //  ⚠ 영업용 화면(detailMode 없음)에는 이 그룹이 붙지 않으므로 포인트·속도에 영향이 없다.
  if (opts.detailMode && opts.identityNo) {
    plan.push({
      key: "incomeReturn",
      label: "종합소득세 신고서",
      path: `${base}/uternaaz110/jonghabsodeugse/singo`,
      spans,
      bizEnc: { BusinessNumber: opts.identityNo }, // 주민번호 13자리 → AES 암호화(BusinessNumber)
      detailOnly: true
    });
  }
  return plan;
}

/** 파라미터(규격) 오류인지 — 날짜 인코딩·인증 감싸기 방식을 바꿔 볼 근거 */
const PARAM_ERROR_RE = /8801026|예기치 않은 오류|매개 변수|Base-64|길이가 잘못되었|값은 null일 수 없습니다|필수 입력/;
function isParamError(res) {
  if (!res || res.Status === "OK") return false;
  const msg = String(res.TargetMessage || res.Message || "");
  const code = Number(res.ErrorCode || 0);
  return PARAM_ERROR_RE.test(msg) || code === 8801026 || code === 7701002;
}

/** 인증(세션) 오류인지 — 이 경우 더 쪼개거나 재시도해도 소용없다 */
const AUTH_FAIL_RE = /토큰 검증 실패|인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|세션이 만료|인증을 완료/;
function isAuthFail(res) {
  if (!res || res.Status === "OK") return false;
  return AUTH_FAIL_RE.test(String(res.TargetMessage || res.Message || ""));
}
/** "자료 없음"을 예외 문구로 돌려주는 경우(전자세금계산서 미발급 연도 등) — 오류와 구분한다 */
function isEmptyLike(res) {
  if (!res || res.Status === "OK") return false;
  return /개체 참조가 개체의 인스턴스로 설정되지 않았습니다/.test(String(res.TargetMessage || res.Message || ""));
}
/* ------------------------------------------------------------------ */
/* 행 추출 — 2026-12-11.02                                               */
/*  틸코 홈택스 응답의 행은 대개 {Status:"OK", Result:{List:[…]}} 이지만    */
/*  실제 응답 모양은 계열·계정에 따라 갈린다.                                 */
/*   · Result 가 바로 배열                                                    */
/*   · Result.List 없이 Result 아래 다른 이름의 배열                          */
/*   · Result 가 **JSON 문자열**(이중 인코딩)                                 */
/*   · 랩퍼 없이 금액 필드만 온 단일 행(Result:{stasAmt:…})                   */
/*  예전 findArray 는 이 중 문자열·단일행을 0건으로 조용히 떨어뜨렸다.        */
/*  0건은 "자료 없음"과 구분되어야 하므로 extractRows 는 네 모양을 모두 편다. */
/* ------------------------------------------------------------------ */
const ROW_KEY_HINT = [
  "stasAmt",
  "ogntxSbtrPmtTxamt",
  "ogntxSbtrScpmTxamt",
  "dcsTxamt",
  "TotaAmt",
  "SumTxamt",
  "totaTrsAmt",
  "romAmt",
  "itrfAmt"
];
/** 랩퍼 없이 온 객체가 "행 한 건"인지 — 금액 필드가 있어야 행으로 본다(진단 응답 오인 방지) */
function looksLikeRow(row) {
  if (!row || typeof row !== "object" || Array.isArray(row)) return false;
  const keys = Object.keys(row);
  if (!keys.length) return false;
  if (keys.some((k) => /^(status|errorcode|message|targetcode|targetmessage|result|resultdata|resultlist)$/i.test(k))) return false;
  const lowered = keys.map((k) => k.toLowerCase());
  return ROW_KEY_HINT.some((k) => lowered.includes(k.toLowerCase()));
}
function extractRows(node, depth = 0) {
  if (!node || depth > 6) return [];
  if (Array.isArray(node)) return node.filter((x) => x && typeof x === "object");
  if (typeof node === "string") {
    // 이중 인코딩된 JSON 문자열 응답
    const s = node.trim();
    if (s.length > 1 && (s[0] === "{" || s[0] === "[")) {
      try {
        return extractRows(JSON.parse(s), depth + 1);
      } catch (e) {
        return [];
      }
    }
    return [];
  }
  if (typeof node !== "object") return [];
  const preferred = ["Result", "ResultData", "ResultList", "List", "list", "Data", "data", "Rows", "rows", "Items", "items"];
  for (const k of preferred) {
    if (node[k] === undefined || node[k] === null) continue;
    const found = extractRows(node[k], depth + 1);
    if (found.length) return found;
  }
  for (const v of Object.values(node)) {
    if (Array.isArray(v) && v.length && typeof v[0] === "object") return v.filter((x) => x && typeof x === "object");
  }
  for (const v of Object.values(node)) {
    const found = extractRows(v, depth + 1);
    if (found.length) return found;
  }
  // 랩퍼 없이 필드만 온 단일 행(예: Result:{stasAmt:..., ogntxSbtrPmtTxamt:...})
  if (looksLikeRow(node)) return [node];
  return [];
}
const rowsOf = (res) => extractRows(res);
/** 홈택스가 "자료 없음"을 Status OK 와 함께 문구로 돌려주는 경우를 구분한다 */
const NO_DATA_RE = /조회된 데이터가 없습니다|조회 ?결과가 ?없|데이터가 없습니다|자료가 없습니다|내역이 없습니다/;
function isNoDataLike(res) {
  if (!res || typeof res !== "object") return false;
  return NO_DATA_RE.test(String(res.TargetMessage || res.Message || ""));
}
/** 여러 기간에서 받은 행을 합친다 — 같은 행이 두 번 오면(기간이 무시된 응답 등) 한 번만 남긴다 */
function dedupeRows(rows) {
  const seen = new Set();
  const out = [];
  for (const r of rows) {
    const k = JSON.stringify(r);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(r);
  }
  return out;
}
function firstKeysOf(rows) {
  const first = Array.isArray(rows) ? rows[0] : null;
  return first && typeof first === "object" ? Object.keys(first).slice(0, 12) : null;
}

/** 성공한 파라미터 방식(날짜 평문/암호문, 인증 객체/평면)을 기억해 다음 호출부터 재사용 */
const dateModeMemo = new Map();
const authModeMemo = new Map();
/** 인증계열(logincheck·사업장목록)에서 실제로 통과한 휴대폰 필드 모양 기억 */
const authShapeMemo = new Map();
/** 한 번 성공한 날짜 인코딩 — 다른 항목의 첫 시도에도 그대로 쓴다(불필요한 재시도 호출 절약) */
let preferredDateMode = null;

/** 잡 하나의 요청 본문 (span 이 있으면 StartDate/EndDate 를 붙인다) */
async function buildJobPayload(session, body, bizEnc, job, mode, span) {
  const extraPlain = { ...(job.plain || {}) };
  const extraEnc = {};
  if (span) Object.assign(mode.dateMode === "enc" ? extraEnc : extraPlain, span);
  if (job.noBiz) {
    if (job.auth === "object" && mode.authMode === "object") return authObjectPayload(session, body, extraPlain, extraEnc);
    return flatAuthPayload(session, body, extraPlain, extraEnc);
  }
  if (job.auth === "object" && mode.authMode === "object") {
    return authObjectPayload(session, body, extraPlain, { ...(bizEnc || {}), ...extraEnc });
  }
  return flatAuthPayload(session, body, extraPlain, { ...(bizEnc || {}), ...extraEnc });
}

/** 잡 하나 실행 (기간 없음: 신고도움·지급명세서). 규격 대체 1회 + 일시 오류 1회 재시도. */
async function runSingleJob(session, body, bizEnc, job) {
  let authMode = job.auth === "object" ? (authModeMemo.get(job.path) || "object") : "flat";
  let attempts = 0;

  const trySend = async (mode) => {
    attempts += 1;
    try {
      return await sendTilko(session, job.path, await buildJobPayload(session, body, bizEnc, job, { dateMode: "plain", authMode: mode.authMode }, null));
    } catch (e) {
      return { Status: "ERROR", Message: `네트워크 오류: ${e.message}` };
    }
  };

  let res = await trySend({ authMode });
  // 규격 오류면 인증 감싸기 방식을 한 번만 바꿔 본다(성공한 방식은 기억한다).
  if (isParamError(res) && job.auth === "object") {
    const alt = authMode === "object" ? "flat" : "object";
    const r2 = await trySend({ authMode: alt });
    if (r2.Status === "OK") {
      authModeMemo.set(job.path, alt);
      authMode = alt;
      res = r2;
    }
  }
  for (let i = 0; i < 1 && res.Status !== "OK" && isRetryable(res); i++) {
    await sleep(500 + Math.floor(Math.random() * 400));
    res = await trySend({ authMode });
  }
  return { job, res, attempts, sampleKeys: firstKeysOf(rowsOf(res)), emptyLike: isEmptyLike(res) };
}

/** 기간 한 조각 조회 — 기간 초과·규격 오류면 반으로 쪼개 다시 시도한다.
 *  거부된 호출은 과금되지 않으므로(12-10 실측: 16건 0P) 쪼개는 데 드는 비용은 없다.
 *  다만 거부된 호출도 Cloudflare subrequest 예산을 먹으므로(48회), 한 항목이 예산을
 *  다 써서 뒤 항목이 굶는 일이 없도록 항목당 호출 상한을 둔다. */
const MIN_SPAN_DAYS = 60; // 이보다 짧으면 더 쪼개지 않는다(약 2개월)
// 한 해가 거부됐을 때 **반으로 한 번만** 쪼갠다. 더 잘게 쪼개면 성공 호출마다 포인트가
// 나가고 Cloudflare 호출 한도에 걸리므로, 그 아래로는 날짜 없는 기본 조회로 넘긴다.
const MAX_SPLIT_DEPTH = 1;
/** 한 항목(API 하나)이 한 번의 조회에서 쓸 수 있는 최대 호출 수 */
const MAX_CALLS_PER_GROUP = 9;
async function fetchSpan(session, body, bizEnc, job, span, dateMode, depth = 0, allowSplit = true) {
  let res;
  try {
    res = await sendTilko(session, job.path, await buildJobPayload(session, body, bizEnc, job, { dateMode, authMode: "flat" }, span));
  } catch (e) {
    res = { Status: "ERROR", Message: `네트워크 오류: ${e.message}` };
  }
  if (res?.Status === "OK") return { ok: true, res, calls: 1, split: false };
  if (isAuthFail(res)) return { ok: false, res, calls: 1, authFail: true, split: false };
  if (allowSplit && depth < MAX_SPLIT_DEPTH && spanDays(span.StartDate, span.EndDate) > MIN_SPAN_DAYS) {
    const [a, b] = splitSpan(span);
    const ra = await fetchSpan(session, body, bizEnc, job, a, dateMode, depth + 1);
    const rb = await fetchSpan(session, body, bizEnc, job, b, dateMode, depth + 1);
    if (ra.ok || rb.ok) {
      return {
        ok: true,
        res: { Status: "OK", Result: [...rowsOf(ra.res), ...rowsOf(rb.res)] },
        calls: ra.calls + rb.calls,
        split: true,
        partial: Boolean(ra.ok !== rb.ok) // 반쪽만 받아졌다 = 그 해 자료의 일부만 반영
      };
    }
    return { ok: false, res: ra.res || rb.res, calls: ra.calls + rb.calls, split: true, authFail: Boolean(ra.authFail && rb.authFail) };
  }
  return { ok: false, res, calls: 1, split: false };
}

/**
 * 수집 항목 하나(여러 기간)를 실행한다.
 *  · 기간별로 조회하고 결과 행을 합친다(중복 제거).
 *  · 모든 기간이 거부되면 날짜 없이 1회 더 시도한다 — 12-10 16:30 실테스트에서 100% 동작한 방식.
 *    (기본 조회창: 납부서 30일 · 전자세금계산서/현금영수증 90일. 0건보다는 낫다.)
 */
async function runHometaxGroup(session, body, bizEnc, group) {
  if (!group.spans) {
    const r = await runSingleJob(session, body, bizEnc, group);
    return {
      group, res: r.res, raw: r.res, ok: r.res?.Status === "OK", rows: rowsOf(r.res).length,
      sampleKeys: r.sampleKeys, emptyLike: r.emptyLike, attempts: r.attempts, windows: []
    };
  }

  let dateMode = dateModeMemo.get(group.path) || preferredDateMode || "plain";
  let resolved = dateModeMemo.has(group.path);
  // 같은 오류가 두 번 연속 나오면 "이 항목은 기간 지정 자체가 안 된다"로 보고 남은 연도는 건너뛴다
  // (연도마다 똑같이 실패하면 포인트·호출만 낭비된다). 곧바로 날짜 없는 기본 조회로 넘어간다.
  let failSig = null;
  let sameFailStreak = 0;
  const windows = [];
  const rows = [];
  const rowsByYear = new Map(); // 창(연도)별 행 — 날짜 필드가 없는 행도 그 해로 귀속한다
  let firstOkRes = null;
  let lastFail = null;
  let authFail = false;
  let calls = 0;
  let partial = false;

  for (let wi = 0; wi < group.spans.length; wi++) {
    if (calls >= MAX_CALLS_PER_GROUP) break; // 항목당 호출 상한(예산 독식 방지)
    const { year, span } = group.spans[wi];
    // 반분할 시도는 그 항목의 첫 기간에서만 한다(전 기간이 똑같이 거부되면 쪼개도 소용없다).
    let out = await fetchSpan(session, body, bizEnc, group, span, dateMode, 0, wi === 0);
    calls += out.calls;
    // 날짜 인코딩은 첫 창에서 한 번만 판별한다(평문이 정본 — 데모 문서 체크박스 기준).
    if (!resolved && out.res && out.res.Status !== "OK" && isParamError(out.res)) {
      const alt = dateMode === "plain" ? "enc" : "plain";
      // 인코딩 판별용 1회 — 여기서는 쪼개지 않는다(호출 수 보호).
      const out2 = await fetchSpan(session, body, bizEnc, group, span, alt, 0, false);
      calls += out2.calls;
      if (out2.ok) {
        dateMode = alt;
        preferredDateMode = alt;
        dateModeMemo.set(group.path, alt);
        out = out2;
      }
    }
    if (out.ok) resolved = true;
    if (out.partial) partial = true;
    windows.push({
      year,
      ok: Boolean(out.ok),
      calls: out.calls,
      split: Boolean(out.split),
      partial: Boolean(out.partial),
      status: out.res?.Status || null,
      errorCode: out.res?.ErrorCode ?? null,
      message: cleanMessage(out.res?.TargetMessage || out.res?.Message) || null,
      rows: rowsOf(out.res).length,
      // 홈택스가 "조회된 데이터가 없습니다"로 돌려준 창인지(0건의 성격을 가른다)
      noData: isNoDataLike(out.res)
    });
    if (out.ok) {
      firstOkRes = firstOkRes || out.res;
      const got = rowsOf(out.res);
      rows.push(...got);
      rowsByYear.set(year, [...(rowsByYear.get(year) || []), ...got]);
    } else {
      lastFail = lastFail || out.res;
      if (out.authFail) {
        authFail = true;
        break;
      }
      const sig = `${out.res?.ErrorCode || ""}|${cleanMessage(out.res?.TargetMessage || out.res?.Message) || ""}`;
      if (sig === failSig) sameFailStreak += 1;
      else {
        failSig = sig;
        sameFailStreak = 1;
      }
      if (sameFailStreak >= 2) break;
    }
  }

  const merged = dedupeRows(rows);
  for (const [y, rs] of [...rowsByYear]) rowsByYear.set(y, dedupeRows(rs));
  const okWindows = windows.filter((w) => w.ok);
  // 모든 연도창이 "OK + 0행 + 자료 없음 문구"면 홈택스가 이 사업자번호의 자료를 안 주는 것이다.
  //  이때 기간 없는 기본 조회(30~90일)를 한 번 더 부르면 같은 결과에 포인트만 더 쓴다(2026-12-11.02).
  const noDataAll = okWindows.length > 0 && okWindows.every((w) => w.rows === 0 && w.noData);
  if (firstOkRes) {
    // 기간을 지정해 "성공"했는데 행이 하나도 없으면, 기간 조건을 무시한 응답일 수 있다.
    // 기간 없이 1회만 더 확인한다(기본 조회창 30~90일 · 50~100P).
    if (merged.length === 0 && calls < MAX_CALLS_PER_GROUP && !noDataAll) {
      calls += 1;
      let noDateOk = null;
      try {
        noDateOk = await sendTilko(session, group.path, await buildJobPayload(session, body, bizEnc, group, { dateMode, authMode: "flat" }, null));
      } catch (e) {
        noDateOk = { Status: "ERROR", Message: `네트워크 오류: ${e.message}` };
      }
      const got = rowsOf(noDateOk);
      if (noDateOk?.Status === "OK" && got.length) {
        return { group, res: { Status: "OK", Result: dedupeRows(got) }, raw: noDateOk, ok: true, rows: got.length, sampleKeys: firstKeysOf(got), windows, calls, emptyRetried: true };
      }
    }
    return {
      group,
      res: { Status: "OK", Result: merged },
      raw: firstOkRes,
      ok: true,
      rows: merged.length,
      sampleKeys: firstKeysOf(merged),
      windows,
      calls,
      partial,
      rowsByYear,
      noData: noDataAll || (merged.length === 0 && isNoDataLike(firstOkRes)),
      noDataRetrySkipped: noDataAll
    };
  }

  // 모든 기간이 거부됐다 → 날짜를 빼고 1회(예전에 확실히 동작하던 방식).
  let noDate = null;
  if (!authFail) {
    calls += 1;
    try {
      noDate = await sendTilko(session, group.path, await buildJobPayload(session, body, bizEnc, group, { dateMode, authMode: "flat" }, null));
    } catch (e) {
      noDate = { Status: "ERROR", Message: `네트워크 오류: ${e.message}` };
    }
    if (noDate?.Status === "OK") {
      const r = rowsOf(noDate);
      return { group, res: noDate, raw: noDate, ok: true, rows: r.length, sampleKeys: firstKeysOf(r), windows, calls, dateFallback: true };
    }
  }
  const failRes = lastFail || noDate;
  return { group, res: failRes, raw: failRes, ok: false, rows: 0, windows, calls, authFail, emptyLike: isEmptyLike(failRes) };
}

/**
 * 수집 항목들을 동시 3개씩 실행한다. Cloudflare Workers 는 동시 연결 6개까지만 열 수 있어
 * 한꺼번에 쏘면 대부분 틸코에 닿기 전에 죽는다(12-07 실측). 인증 오류가 반복되면 남은 항목은
 * 건너뛴다(포인트 보호). 기간·규격 오류는 인증 오류로 세지 않는다.
 */
async function runHometaxGroups(session, body, bizEnc, groups, prefetched = {}, concurrency = 4) {
  const results = new Array(groups.length);
  let cursor = 0;
  let authErrors = 0;
  let aborted = false;

  const workers = Array.from({ length: Math.max(1, Math.min(concurrency, groups.length)) }, async () => {
    for (;;) {
      const idx = cursor++;
      if (idx >= groups.length) return;
      const group = groups[idx];
      const pre = prefetched[group.key];
      if (pre) {
        const res = pre.res || pre;
        const r = rowsOf(res);
        results[idx] = { group, res, raw: res, ok: res?.Status === "OK", rows: r.length, sampleKeys: firstKeysOf(r), windows: [], emptyLike: isEmptyLike(res), prefetched: true };
        continue;
      }
      if (aborted) {
        results[idx] = {
          group,
          res: { Status: "SKIPPED", Message: "간편인증 오류가 반복되어 나머지 조회를 생략했습니다(포인트 보호)." },
          ok: false,
          rows: 0,
          windows: [],
          skipped: true
        };
        continue;
      }
      const r = await runHometaxGroup(session, body, group.bizEnc || bizEnc, group);
      results[idx] = r;
      if (r.authFail) {
        authErrors += 1;
        if (authErrors >= 2) aborted = true;
      } else if (r.ok) {
        authErrors = 0;
      }
    }
  });
  await Promise.all(workers);
  return results;
}

/**
 * 홈택스 인증계열(사업장 목록·승인확인) 호출 — Auth 객체 규격이 정본이고,
 * 규격 오류가 나면 평면 방식으로 한 번 바꿔 보고 성공한 쪽을 기억한다.
 */
async function sendHometaxAuthFamily(session, body, path, opts = {}) {
  // 2026-12-10.11: Status OK + **0행** 은 "인증은 됐지만 목록이 비었다"는 뜻이다. 예전에는 이걸
  // 성공으로 채택해 필드 별칭을 바꿔 볼 기회를 잃었다(사업자상태 미확인(목록없음)의 한 원인).
  //
  // 2026-12-10.13 (1단계 자동조회 실패 수정): 틸코는 **규격이 틀리면 포인트를 차감하지 않고**
  // HTTP 500 "An error has occurred." 만 돌려준다. 규격이 통과하면 승인 전이어도 정상 응답
  // (Status OK / 토큰 오류·사유)이 온다. 그러므로 사유 없는 500 은 "미승인"이 아니라
  // "이 필드 모양이 틀렸다"는 신호로 읽고 다음 모양으로 넘어가야 한다.
  //   · 이전 코드는 UserCellphone(데모 HTML 의 input id)을 1순위로 보내 500 을 맞고,
  //     stopOnGenericError 로 즉시 반환해 UserCellphoneNumber 모양을 시도조차 못 했다
  //     (21:25 이후 logincheck 과금 0건 = 실제로는 규격 거부였던 흔적).
  //   · 통답(Status OK·토큰 오류·사유 있는 오류)이 온 모양은 기억해 다음 호출부터 먼저 쓴다.
  const wantRows = Boolean(opts.wantRows);
  const isLight = /logincheck/i.test(path);
  const okEnough = (r) => r?.Status === "OK" && (!wantRows || rowsOf(r).length > 0);
  const shapes = isLight
    ? [
        { shape: "object", phone: "number" }, // 데모 문서 표기(UserCellphoneNumber) + Auth 객체
        { shape: "flat", phone: "number" },   // v1.0 C# 샘플 표기(평면 본문)
        { shape: "object", phone: "alias" },  // UserCellphone 별칭
        { shape: "object", phone: "both" }
      ]
    : [
        { shape: "object", phone: "alias" },  // 사업장 목록에서 이미 검증된 순서(유지)
        { shape: "object", phone: "number" },
        { shape: "object", phone: "both" },
        { shape: "flat", phone: "number" }
      ];
  const memo = authShapeMemo.get(path);
  if (memo) {
    const idx = shapes.findIndex((s) => s.shape + ":" + s.phone === memo);
    if (idx > 0) shapes.unshift(shapes.splice(idx, 1)[0]);
  }

  const attempts = [];
  let best = null; // 사유 없는 500(규격 거부)보다, 실제 사유가 담긴 응답을 남긴다
  let last = null;
  let emptyOkSeen = 0; // OK+0행을 몇 번 봤는지 — 모양을 두 번까지만 바꿔 본다(과금 상한)
  for (const s of shapes) {
    if (session && typeof session.calls === "number" && session.calls >= MAX_TILKO_CALLS) break;
    const payload = s.shape === "object"
      ? await authObjectPayload(session, body, {}, {}, { phoneFields: s.phone })
      : await flatAuthPayload(session, body, {}, {}, { phoneFields: s.phone });
    const res = await sendTilko(session, path, payload);
    last = res;
    const generic = isGenericTilkoError(res);
    attempts.push({
      shape: s.shape + ":" + s.phone,
      http: res?._http ?? null,
      status: res?.Status || null,
      errorCode: res?.ErrorCode ?? null,
      message: cleanMessage(res?.TargetMessage || res?.Message) || null
    });
    if (okEnough(res)) {
      authShapeMemo.set(path, s.shape + ":" + s.phone);
      return withAttempts(res, attempts);
    }
    if (!generic && !best) best = res;
    // 규격이 통과한 응답이면 필드 모양을 더 바꾸지 않는다.
    // (단, 사업장 목록이 OK+0행인 경우는 .11 대로 별칭을 바꿔 **한 번만** 더 본다.
    //  모양이 4개라 그대로 두면 0행 계정에서 200P×4 = 800P 가 나간다 — 2026-12-10.14 상한)
    const emptyOk = wantRows && res?.Status === "OK" && rowsOf(res).length === 0;
    if (emptyOk) emptyOkSeen += 1;
    const decided = !emptyOk && !generic && !isParamError(res) &&
      (res?.Status === "OK" || isAuthFail(res) || Boolean(String(res?.TargetCode || "").trim()));
    if (decided) {
      // 규격이 통과한 응답(승인 전 토큰 오류 등)도 기억한다 — 다음 폴링부터 첫 모양만 보낸다.
      authShapeMemo.set(path, s.shape + ":" + s.phone);
      break;
    }
    if (emptyOkSeen >= 2) break;
  }
  return withAttempts(best || last, attempts);
}

/** 홈택스 승인확인(로그인체크) — v2.0 이 정본(2026-12-10 실측, 아래 주석) */
const HOMETAX_LOGINCHECK_V1 = "/api/v1.0/hometaxsimpleauth/logincheck";

/**
 * 홈택스 간편인증 완료여부 확인 — **v1.0 logincheck** 로 나간다.
 *
 * ⚠ 2026-12-10.14 회귀 기록: 승인 확인만 v2.0 LoginCheck 로 바꿨더니 v2.0 은 v1.0 토큰을
 *   읽지 못해(8801009/OACX_TOKEN_ERROR) 승인을 마쳐도 자동 조회·수동 버튼이 모두 막혔다.
 *   인증 요청(/api/hometax/auth)이 v1.0 토큰을 발급하므로 확인도 v1.0 이어야 한다(.15 복구).
 *   v1.0 미승인 응답은 사유 없는 500(과금 없음)이라 승인 전 폴링 비용도 나가지 않는다.
 *   승인이 확정되지 않으면 신고도움(uternaat32, 100P) 응답 내용으로 한 번 더 판정한다.
 */
async function hometaxLoginCheck(apiKey, body, sessionOverride) {
  const session = sessionOverride || await createTilkoSession(apiKey);
  return sendHometaxAuthFamily(session, body, HOMETAX_LOGINCHECK_V1);
}

/** 신고도움(uternaat32) 조회 job — 사업자번호가 필요 없어 승인 확인용으로도 쓴다 */
function hometaxHelpJob(nowYear) {
  return {
    key: "help",
    label: "종합소득세 신고도움",
    path: "/api/v1.0/hometaxsimpleauth/uternaat32",
    auth: "object",
    noBiz: true,
    plain: { Year: String(nowYear - 1) }
  };
}

/**
 * 사업자번호가 필요 없는 첫 호출(신고도움, 100P)로 인증 상태를 확인한다.
 * 승인된 세션에서는 그 결과를 첫 배치에 그대로 재사용한다(100P 절약).
 */
async function probeHometaxAuth(session, body, nowYear) {
  return runSingleJob(session, body, {}, hometaxHelpJob(nowYear));
}

/**
 * 신고도움 응답이 '승인된 세션'인지 판정한다.
 * 승인 전에도 Status OK 와 빈(또는 의미 없는) 행이 올 수 있으므로, 응답에서 실제
 * 신고도움 내용(기장의무·경비율·상호·사업자번호 등)이 확인될 때만 승인으로 본다.
 */
function helpApproved(res) {
  if (!res || res.Status !== "OK") return false;
  const help = summarizeIncomeTaxHelp(res, new Date().getFullYear());
  if (!help) return false;
  return Boolean(
    help.bookingDuty || help.expenseRate || help.taxGuideType ||
    help.bizName || help.bizNo || help.addr || help.closedDate || help.hasPdf
  );
}



/** 응답에 시도 이력(진단용)을 붙인다 — 고객 화면에는 내보내지 않는다 */
function withAttempts(res, attempts) {
  if (!res || typeof res !== "object") return res;
  try {
    Object.defineProperty(res, "_attempts", { value: attempts, enumerable: false, configurable: true });
  } catch (_) { /* 무시 */ }
  return res;
}


/** 메시지에서 HTML 태그·줄바꿈을 걷어내고 길이를 줄인다 */
function cleanMessage(msg) {
  if (!msg) return null;
  return String(msg)
    .replace(/<br\s*\/?>/gi, " ")
    .replace(/<[^>]+>/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 300);
}

/** 재시도할 만한 일시 오류인지 (인증·파라미터 오류는 재시도하지 않는다) */
function isRetryable(res) {
  if (!res) return true;
  const code = Number(res.ErrorCode || 0);
  if (res._http && res._http >= 500) return true;
  if (res._http === 429) return true;
  const msg = String(res.TargetMessage || res.Message || "");
  if (/토큰 검증 실패|인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|매개 변수 이름|8801026|예기치 않은 오류/.test(msg)) return false;
  if (code === 8801026 || code === 8801009) return false;
  return /일시적|잠시|시간 ?초과|timeout|과부하|부하|다시 시도|잠시 후/.test(msg);
}

/** 실패 사유를 화면 문구로 정리 */
function buildHometaxNotes(diagnostics, { nowYear }) {  const notes = [];
  // 종합소득세 납부서 보완 조회(주민등록번호) 결과 — 어느 번호로 잡혔는지 남긴다.
  const napbuDoc = diagnostics.find((d) => d.key === "napbuIncome");
  const idr = napbuDoc && napbuDoc.identityRetry;
  if (idr && idr.used) {
    notes.push(
      (idr.rows || 0) > 0
        ? "종합소득세 납부서는 사업자등록번호 조회에서 0건이라 주민등록번호로 한 번 더 조회해 납부세액을 채웠습니다."
        : "종합소득세 납부서는 사업자등록번호·주민등록번호 조회 모두에서 확인되지 않았습니다(담당 세무사 확인)."
    );
  }
  // 홈택스가 "조회된 데이터가 없습니다"로 돌려준 항목 — 오류가 아니라 **자료·권한 문제**다.
  //  (예전에는 이 0건에 아무 설명이 없어 화면이 빈 채로 끝났다. 2026-12-11.02)
  const noDataDocs = diagnostics.filter((d) => d.noData && !d.skipped);
  if (noDataDocs.length) {
    const labels = noDataDocs.map((d) => d.label).join(", ");
    const calls = noDataDocs.reduce((a, d) => a + (d.calls || 0), 0);
    notes.push(
      `${labels} 항목은 홈택스가 "조회된 데이터가 없습니다"로 응답했습니다(API ${noDataDocs.length}종 · 호출 ${calls}회 과금). ` +
        "파라미터·응답 형식 문제가 아니라 이 사업자번호의 신고서·납부서가 개인 간편인증 조회에 잡히지 않는 경우입니다 — 세무대리(세무사) 신고분이거나, 인증한 홈택스 계정 명의와 사업자번호가 다를 때 이렇게 옵니다. 담당 세무사에게 연도별 결정세액을 요청하거나 홈택스 화면 캡처로 확인해 주세요."
    );
  }
  const hard = diagnostics.filter((d) => !d.ok && !d.optional && !d.skipped && !d.empty);
  const skipped = diagnostics.filter((d) => d.skipped && !/한도/.test(String(d.message || "")));
  const emptyData = diagnostics.filter((d) => d.empty);

  if (emptyData.length) {
    // "개체 참조가 …설정되지 않았습니다" 는 자료가 없다는 뜻이 아니라 **사이트(홈택스) 측 처리 예외**다.
    // 둘을 같이 적으면 "발행 내역이 없다"로 오해되므로 나눠 적는다(2026-12-10.13).
    const siteErr = emptyData.filter((d) => /개체 참조|Object reference/i.test(String(d.message || "")));
    const plainEmpty = emptyData.length - siteErr.length;
    if (plainEmpty > 0) {
      notes.push(
        `${plainEmpty}건은 해당 연도 자료(전자세금계산서 발행·수취 내역 등)가 없어 빈 결과로 돌아왔습니다(사이트 응답 문구). 발행 내역이 있는 연도는 집계에 반영됩니다.`
      );
    }
    if (siteErr.length) {
      const labels = siteErr.slice(0, 3).map((d) => d.label).join(", ");
      notes.push(
        `${siteErr.length}건(${labels})은 홈택스 측 처리 예외(개체 참조 오류)로 응답이 오지 않았습니다. 발행 내역이 없다는 뜻이 아니며, 담당 세무사가 직접 확인합니다.`
      );
    }
  }
  // 배달·카드 매출 위주 업종은 전자세금계산서가 없어 매출이 0처럼 보인다 — 무엇을 근거로 했는지 밝힌다.
  const vatDoc = diagnostics.find((d) => d.key === "vatReturn");
  if (vatDoc && vatDoc.ok && (vatDoc.rows || 0) > 0) {
    notes.push("연도별 매출은 부가가치세 신고서의 공급가액(사업자가 신고한 값)을 우선 적용했습니다. 카드·배달 매출이 대부분인 업종은 이 값이 실제 매출에 가장 가깝습니다.");
  } else if (vatDoc && !vatDoc.ok) {
    notes.push("부가가치세 신고서를 가져오지 못해 매출은 전자세금계산서·현금영수증 거래자료 합계로만 계산했습니다.");
  }
  // 현금영수증·전자세금계산서 API는 조회기간을 지정할 수 없다(지정하면 8801026 으로 거부).
  const windowed = diagnostics.filter((d) => ["cashSales", "cashPurchase", "sales", "purchase"].includes(d.key));
  const windowedOk = windowed.filter((d) => d.ok);
  if (windowedOk.length) {
    notes.push("현금영수증·전자세금계산서는 조회 API가 기간 지정을 받지 않아 최근 90일 자료만 반영됩니다(전체 기간 매출은 부가세 신고 공급가액 기준).");
  }

  // 일부 기간만 받은 항목 / 기간 없이 받은 항목 — 숫자가 작게 보이는 이유를 밝힌다.
  const partial = diagnostics.filter((d) => d.ok && d.partial && !d.dateFallback);
  if (partial.length) {
    notes.push(`${partial.length}개 항목은 일부 연도 조회가 거부되어 받은 연도만 반영했습니다(연도별 상세 참고).`);
  }
  const fallback = diagnostics.filter((d) => d.dateFallback);
  if (fallback.length) {
    notes.push(`${fallback.length}개 항목은 연도 지정 조회가 거부되어 기본 조회기간(최근 30~90일) 자료만 반영했습니다.`);
  }
  const overBudget = diagnostics.filter((d) => d.skipped && /한도/.test(String(d.message || "")));
  if (overBudget.length) {
    notes.push(`${overBudget.length}개 항목은 한 번에 부를 수 있는 조회 수(한도)에 걸려 생략했습니다. 다시 조회하면 대부분 채워집니다.`);
  }

  if (hard.length) {
    const authFail = hard.filter((d) => /토큰 검증 실패|인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|세션이 만료/.test(String(d.message || "")));
    if (authFail.length === hard.length && authFail.length > 0) {
      notes.push("홈택스 간편인증 로그인이 되지 않아 자료를 가져오지 못했습니다. 인증을 다시 요청한 뒤 스마트폰 승인 후 조회해 주세요.");
    } else {
      notes.push(`자료 ${hard.length}건을 가져오지 못했습니다. 아래 '조회 진단'에서 API별 사유를 확인할 수 있습니다.`);
    }
    const groups = new Map();
    for (const d of hard) {
      const key = `${d.errorCode || ""}|${d.message || "사유 미상"}`;
      const g = groups.get(key) || { count: 0, code: d.errorCode, message: d.message, labels: [] };
      g.count += 1;
      if (g.labels.length < 3) g.labels.push(d.label);
      groups.set(key, g);
    }
    [...groups.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, 2)
      .forEach((g) => {
        const tail = g.count > g.labels.length ? ` 외 ${g.count - g.labels.length}건` : "";
        notes.push(`${g.labels.join(", ")}${tail} → ${g.message || "사유 미상"}${g.code ? ` (코드 ${g.code})` : ""}`);
      });
  } else if (diagnostics.some((d) => d.ok) && !emptyData.length) {
    const empty = diagnostics.filter((d) => d.ok && (d.key === "sales" || d.key === "purchase") && !d.keys?.length);
    if (empty.length) notes.push("전자세금계산서 매출·매입 내역이 없습니다(미발급·거래 없음 — 배달·카드 매출 위주 업종은 대개 없습니다).");
  }

  const payroll = diagnostics.find((d) => d.key === "payroll");
  if (payroll && !payroll.ok && !payroll.skipped) {
    if (payroll.http === 404) notes.push("홈택스 지급명세서 제출내역 API는 이 틸코 계약에서 열려 있지 않습니다(HTTP 404). 근로자·보수내역은 고용·산재토탈서비스(2단계) 보수총액 신고내역으로 채웁니다.");
    else if (payroll.message) notes.push("지급명세서 제출내역 조회 실패: " + payroll.message);
  }

  if (skipped.length) {
    notes.push(`간편인증 오류가 반복되어 남은 조회 ${skipped.length}건은 실행하지 않았습니다(포인트 소모 방지).`);
  }

  if (!notes.length && !diagnostics.some((d) => d.ok)) {
    notes.push(`${nowYear}년 기준 자료를 받았지만 표시할 금액이 없습니다.`);
  }
  return notes;
}

/**
 * 한 줄 진단(시트 '비고'). 다음 실행에서 "행이 0개인지 · 오류인지 · 기간을 무시했는지"를
 * 시트만 보고 알 수 있게 API별 상태·행 수와 첫 행 키를 남긴다(고객 화면에는 노출하지 않는다).
 */
const DIAG_SHORT = {
  help: "도움",
  vatReturn: "부가신고",
  napbuIncome: "종소납",
  napbuVat: "부가납",
  napbuWht: "원천납",
  cashSales: "현금매출",
  cashPurchase: "현금매입",
  sales: "세금매출",
  purchase: "세금매입",
  payroll: "지급"
};
/** OK 인데 행이 0개일 때 응답 모양을 한 눈에 — 다음 조회에서 원인을 좁히는 단서가 된다 */
function describeHometaxShape(res) {
  if (!res || typeof res !== "object") return "";
  const r = res.Result;
  let rt;
  if (r === undefined) rt = "none";
  else if (r === null) rt = "null";
  else if (Array.isArray(r)) rt = `arr${r.length}`;
  else if (typeof r === "object") rt = `obj{${Object.keys(r).slice(0, 4).join(",")}}`;
  else rt = typeof r;
  const top = Object.keys(res).filter((k) => !k.startsWith("_") && k !== "Result").slice(0, 4).join(",");
  return `R:${rt}${top ? ` top[${top}]` : ""}`.slice(0, 80);
}
function buildHometaxDiagLine(diagnostics) {
  if (!Array.isArray(diagnostics) || !diagnostics.length) return "";
  const parts = diagnostics.map((d) => {
    const tag = DIAG_SHORT[d.key] || d.key;
    // N = 홈택스가 "자료 없음"으로 답한 0건(오류·파싱 실패와 구분)
    const mark = d.skipped ? "-" : d.ok ? (d.rows ? (d.emptyRetried ? "R" : "O") : d.noData ? "N" : "O") : d.empty ? "E" : "X";
    const extra = d.ok ? String(d.rows ?? 0) : d.errorCode ? String(d.errorCode) : "-";
    return `${tag}${mark}${extra}`;
  });
  // 0행으로 성공한 항목이 있으면 그 중 하나의 응답 모양을 붙인다(파싱 실패와 자료 없음 구분).
  const emptyOk = diagnostics.find((d) => d.ok && (d.rows || 0) === 0 && d.shape);
  const shape = emptyOk ? ` · ${DIAG_SHORT[emptyOk.key] || emptyOk.key} ${emptyOk.shape}` : "";
  return (`진단 ${parts.join(" ")}${shape}`).slice(0, 300);
}
/**
 * 시트 '비고'에 남길 API별 한 줄 진단 (2026-12-11.02)
 *  다음에 또 0건이 나와도 시트만 보고 "자료 없음인지·응답 모양이 다른지·몇 회 불렀는지"를
 *  바로 알 수 있게 상태·행수·연도창·호출수·응답모양·원문을 한 줄로 묶는다.
 */
function buildHometaxDiagReport(diagnostics) {
  if (!Array.isArray(diagnostics) || !diagnostics.length) return "";
  return diagnostics
    .map((d) => {
      const bits = [`${DIAG_SHORT[d.key] || d.key}=${d.status || "-"}`];
      bits.push(`rows:${d.rows ?? 0}`);
      bits.push(`win:${d.okWindows ?? 0}/${d.windows ?? 0}`);
      if (d.windowRows && d.windowRows.length) bits.push(`perY:${d.windowRows.map((w) => `${w.y}:${w.rows}`).join(",")}`);
      bits.push(`calls:${d.calls ?? "-"}`);
      if (d.noData) bits.push("noData");
      if (d.dateFallback) bits.push("dateFallback");
      if (d.emptyRetried) bits.push("emptyRetried");
      if (d.shape) bits.push(d.shape);
      if (d.message) bits.push(`msg:${d.message}`);
      return bits.join(" ");
    })
    .join(" | ");
}

/* ------------------------------------------------------------------ */
/* 비공개 정밀 수집(detailMode) — 신고서 상세·사업장 진단 구조화          */
/*  · 응답에는 원시 주요 항목(stasAmt·ogntxSbtrPmtTxamt·dcsTxamt …)을     */
/*    그대로 담되, 주민등록번호는 어떤 형태로도 돌려주지 않는다.            */
/*  · 영업용(/api/hometax/check 기본) 응답에는 이 블록이 붙지 않는다.        */
/* ------------------------------------------------------------------ */
const DETAIL_AMT_KEYS = [
  "stasAmt",
  "ogntxSbtrPmtTxamt",
  "dcsTxamt",
  "txamt",
  "TotaAmt",
  "SumTxamt",
  "totaTrsAmt",
  "itrfAmt"
];
const ID_TEXT_RE = /\d{6}\s*-?\s*\d{7}/;
const ID_KEY_RE = /(rrn|jumin|resno|rgno|주민)/i;

/** 대소문자 무관 필드 조회 */
function lowerGet(row, key) {
  if (!row || typeof row !== "object") return undefined;
  const want = String(key).toLowerCase();
  for (const [k, v] of Object.entries(row)) if (k.toLowerCase() === want) return v;
  return undefined;
}

/** 주민등록번호·인증값이 섞이지 않게 행을 정리한다(화면·로그 공통) */
function safeDetailRow(row, depth = 0) {
  if (!row || typeof row !== "object") return row;
  if (Array.isArray(row)) return row.slice(0, 200).map((x) => safeDetailRow(x, depth + 1));
  if (depth > 4) return null;
  const out = {};
  for (const [k, v] of Object.entries(row)) {
    if (ID_KEY_RE.test(k)) continue;
    if (typeof v === "string") out[k] = ID_TEXT_RE.test(v) ? v.replace(ID_TEXT_RE, "******-*******") : v;
    else if (v && typeof v === "object") out[k] = safeDetailRow(v, depth + 1);
    else out[k] = v;
  }
  return out;
}

/** 행에서 금액성 주요 항목만 숫자로 꺼낸다(없는 키는 생략) */
function detailAmounts(row) {
  const out = {};
  for (const key of DETAIL_AMT_KEYS) {
    const v = lowerGet(row, key);
    if (v === undefined || v === null || v === "") continue;
    const n = toNum(v);
    out[key] = n === null ? String(v).slice(0, 40) : n;
  }
  return out;
}

/**
 * detailMode 응답 본문 — 표 B(부가세 기수별)·표 C(종소세 신고서 연도별)·
 * 사업장 목록 진단·납부서 3종을 한 덩어리로 만든다.
 */
function buildDetailBundle(ctx) {
  const { years, byKey, rowsOfYear, taxDocs, bizSummary, bizSource, bizStatus, wanted, identityUsed } = ctx;

  /* 1) 종합소득세 신고서 — 주민등록번호 13자리 축(연도별) */
  const incomeGroup = byKey ? byKey["incomeReturn"] : null;
  let income;
  if (!identityUsed) {
    income = {
      used: false,
      label: "종합소득세 신고서",
      axis: "주민등록번호 13자리(AES)",
      reason: "주민등록번호 13자리가 없어 종합소득세 신고서를 조회하지 않았습니다.",
      years: []
    };
  } else if (!incomeGroup) {
    income = {
      used: false,
      label: "종합소득세 신고서",
      axis: "주민등록번호 13자리(AES)",
      reason: "종합소득세 신고서 조회가 수집 계획에 없었습니다.",
      years: []
    };
  } else {
    const winOf = (y) =>
      (Array.isArray(incomeGroup.windows) ? incomeGroup.windows.find((w) => w.year === y) : null) || {};
    const yearDetail = years.map((y) => {
      const rows = typeof rowsOfYear === "function" ? rowsOfYear("incomeReturn", y) : [];
      const first = rows[0] || null;
      const w = winOf(y);
      return {
        year: y,
        rows: rows.length,
        status: w.status || null,
        errorCode: w.errorCode ?? null,
        message: w.message || null,
        // 원시 주요 항목(과세표준·납부세액·결정세액 …)
        amounts: detailAmounts(first),
        taxBase: toNum(lowerGet(first, "stasAmt")),
        determinedTax: toNum(lowerGet(first, "dcsTxamt")),
        paidTax: toNum(lowerGet(first, "ogntxSbtrPmtTxamt")),
        sample: safeDetailRow(first)
      };
    });
    const all = rowsOf(incomeGroup.res);
    const totalOf = (key) => all.reduce((a, r) => a + (toNum(lowerGet(r, key)) || 0), 0);
    /* 귀속연도별 합산 — 신고서는 보통 다음 해 5월에 들어오므로 창 연도와 귀속연도가 다르다 */
    const attr = new Map();
    for (const r of all) {
      const ay = yearOfRow(lowerMap(r), ["txnrmEndDt", "txnrmStrtDt", "sbmsYm", "rtnDt", "pymnYm", "txnrmYm"]);
      if (!ay) continue;
      const acc = attr.get(ay) || { year: ay, rows: 0, taxBase: 0, determinedTax: 0, paidTax: 0 };
      acc.rows += 1;
      acc.taxBase += toNum(lowerGet(r, "stasAmt")) || 0;
      acc.determinedTax += toNum(lowerGet(r, "dcsTxamt")) || 0;
      acc.paidTax += toNum(lowerGet(r, "ogntxSbtrPmtTxamt")) || toNum(lowerGet(r, "ogntxSbtrScpmTxamt")) || 0;
      attr.set(ay, acc);
    }
    income = {
      used: true,
      label: "종합소득세 신고서",
      axis: "주민등록번호 13자리(AES)",
      path: "/api/v1.0/hometaxsimpleauth/uternaaz110/jonghabsodeugse/singo",
      status: incomeGroup.res ? incomeGroup.res.Status || null : null,
      ok: Boolean(incomeGroup.ok),
      count: all.length,
      years: yearDetail,
      byAttributionYear: [...attr.values()].sort((a, b) => b.year - a.year),
      totals: {
        taxBase: totalOf("stasAmt"),
        determinedTax: totalOf("dcsTxamt"),
        paidTax: totalOf("ogntxSbtrPmtTxamt")
      },
      rows: all.slice(0, 80).map((r) => safeDetailRow(r)),
      noData: Boolean(incomeGroup.noData),
      shape: describeHometaxShape(incomeGroup.res),
      note: all.length ? null : "종합소득세 신고서 응답에 행이 없습니다(신고 이력 없음 또는 주민번호 축 불일치)."
    };
  }

  /* 2) 부가가치세 신고서 — 기수(과세기간)별 원시 항목 */
  const vatGroup = byKey ? byKey["vatReturn"] : null;
  const vatRows = vatGroup ? rowsOf(vatGroup.res) : [];
  const vatPeriods = vatRows
    .map((r) => {
      const start = String(lowerGet(r, "txnrmStrtDt") || "");
      const end = String(lowerGet(r, "txnrmEndDt") || "");
      return {
        year: Number(start.slice(0, 4)) || null,
        period: start && end ? start + "~" + end : start || end || "",
        term: lowerGet(r, "stmnKndCd") || null,
        amounts: detailAmounts(r),
        taxBase: toNum(lowerGet(r, "stasAmt")),
        paidTax: toNum(lowerGet(r, "ogntxSbtrPmtTxamt")),
        determinedTax: toNum(lowerGet(r, "dcsTxamt")),
        sample: safeDetailRow(r)
      };
    })
    .sort((a, b) => String(b.period).localeCompare(String(a.period)));
  const vatSum = (key) => vatRows.reduce((a, r) => a + (toNum(lowerGet(r, key)) || 0), 0);
  const vatReturn = {
    label: "부가가치세 신고서",
    path: "/api/v1.0/hometaxsimpleauth/uternaaz110/bugagachise/singo",
    status: vatGroup && vatGroup.res ? vatGroup.res.Status || null : null,
    ok: Boolean(vatGroup && vatGroup.ok),
    count: vatRows.length,
    periods: vatPeriods.slice(0, 60),
    totals: {
      taxBase: vatSum("stasAmt"),
      paidTax: vatSum("ogntxSbtrPmtTxamt"),
      determinedTax: vatSum("dcsTxamt")
    },
    rows: vatRows.slice(0, 80).map((r) => safeDetailRow(r))
  };

  /* 3) 사업장 목록(MyBusinessRegistrations2) 진단 */
  const list = (bizSummary && Array.isArray(bizSummary.allBiz) ? bizSummary.allBiz : []).map((b) => ({
    bizNo: b.bizNo || null,
    bizName: b.bizName || null,
    bizStatus: b.bizStatus || null,
    bizClosed: b.bizClosed ?? null,
    bizClosedDate: b.bizClosedDate || null,
    openDate: b.openDate || null,
    addr: b.addr || null
  }));
  const matched = list.filter((b) => digits(b.bizNo) === digits(wanted));
  const bizRegistrations = {
    status: bizStatus || null,
    source: bizSource || null,
    rows: list.length,
    rawCount: (bizSummary && bizSummary.rawCount) || 0,
    matched: matched.length > 0,
    list,
    diagnosis: "",
    note: ""
  };
  bizRegistrations.diagnosis = !list.length
    ? "홈택스 사업장 목록 0곳 — 명의 불일치이거나 목록 API 무응답입니다. 대표자 본인 인증·사업자 상태를 직접 확인해야 합니다."
    : matched.length
    ? "입력한 사업자번호가 홈택스 사업장 목록에 있습니다."
    : "입력한 사업자번호가 홈택스 사업장 목록에 없습니다 — 명의(대표자) 불일치 여부를 확인하세요.";
  bizRegistrations.note = bizRegistrations.diagnosis;

  /* 4) 납부서 3종 요약(기존 taxDocs 재사용) */
  const napbu = {};
  for (const key of ["napbuIncome", "napbuVat", "napbuWht"]) {
    const d = (taxDocs || {})[key] || {};
    napbu[key] = {
      label: d.label || key,
      status: d.status || null,
      count: d.count || 0,
      amount: d.amount || 0,
      hasPdf: Boolean(d.hasPdf),
      byYear: d.byYear || {}
    };
  }

  const notes = [];
  if (identityUsed && income.used && !income.count) {
    notes.push("종소세 신고서 0건 — 신고 이력이 없거나 주민번호 축이 맞지 않습니다.");
  }
  if (!bizRegistrations.matched) notes.push("사업장 목록 진단: " + bizRegistrations.diagnosis);
  if (!vatRows.length) notes.push("부가세 신고서 0건 — 간이과세·면세 사업자이거나 기간 창이 맞지 않습니다.");
  if (vatPeriods.some((x) => Number(x.taxBase || 0) > 0 && !Number(x.paidTax || 0))) {
    notes.push("과세표준이 있는데 납부세액이 0인 기수가 있습니다 — 면세·간이과세 여부 확인.");
  }

  return {
    mode: "admin",
    version: "detail-2026-12-11.02",
    generatedAt: new Date().toISOString(),
    incomeReturn: income,
    vatReturn,
    bizRegistrations,
    napbu,
    notes
  };
}

async function collectHometax(session, body, bizNo, opts = {}) {
  const nowYear = new Date().getFullYear();
  const years = [];
  for (let i = 0; i < YEARS_BACK; i++) years.push(nowYear - i);

  if (!bizNo) {
    return { ok: false, message: "조회할 사업자등록번호가 없습니다.", years: [], documents: [], notes: [], diagnostics: [] };
  }

  const bizEnc = { BusinessNumber: bizNo };
  const identityNo = identityNumberOf(body);
  // detailMode(비공개 정밀 수집)에서만 계획에 종소세 신고서(주민번호 축) 그룹이 붙는다.
  const groups = buildHometaxPlan(nowYear, years, { detailMode: Boolean(opts.detailMode), identityNo });
  const prefetched = opts.prefetched || {};

  const results = await runHometaxGroups(session, body, bizEnc, groups, prefetched);

  /*
   * 종합소득세 납부서 보완 조회 (2026-12-10.18)
   *  · 개인사업자의 종합소득세 납부서는 사업자등록번호로 조회하면 0건이 흔하고,
   *    주민등록번호(13자리)로는 잡힌다. 틸코 문서(UTERNAAZ110/JongHabSoDeugSe/NapBu)의
   *    BusinessNumber 설명이 "사업자등록번호 또는 주민등록번호(10자리 또는 13자리)"이다.
   *  · 그래서 사업자번호 조회가 **0건일 때만** 주민번호를 BusinessNumber(같은 AES 암호화)로 넣어
   *    napbuIncome 을 한 번 더 조회한다. 1건이라도 나왔으면 부르지 않는다(중복·포인트 낭비 방지).
   *  · 인증 실패·예산 초과로 이미 끝난 항목은 다시 부르지 않는다(같은 이유로 또 실패한다).
   */
  const napbuIncomeIdx = results.findIndex((r) => r && r.group && r.group.key === "napbuIncome");
  let identityRetry = null;
  if (napbuIncomeIdx >= 0) {
    const first = results[napbuIncomeIdx];
    const firstRows = Number(first.rows || 0);
    const idNo = identityNumberOf(body);
    const canRetry = firstRows === 0 && idNo && !first.authFail && !first.skipped && !(session && session.calls >= MAX_TILKO_CALLS);
    if (canRetry) {
      const retry = await runHometaxGroup(session, body, { BusinessNumber: idNo }, first.group);
      identityRetry = {
        used: true,
        source: "identity",
        businessNumberRows: firstRows,
        rows: Number(retry.rows || 0),
        ok: Boolean(retry.ok),
        calls: retry.calls ?? null,
        errorCode: retry.res?.ErrorCode ?? null,
        message: cleanMessage(retry.res?.TargetMessage || retry.res?.Message) || null
      };
      // 주민번호로 납부서를 찾았으면 그 결과를 쓴다. 못 찾았으면 원래(0건) 결과를 두고 사유만 남긴다.
      results[napbuIncomeIdx] = (retry.rows || 0) > 0 ? retry : first;
      results[napbuIncomeIdx].identityRetry = identityRetry;
    }
  }

  const byKey = {};
  for (const r of results) byKey[r.group.key] = r;
  const resOf = (k) => byKey[k]?.res || null;
  /** 기간별 응답을 합치기 전의 첫 성공 응답(첨부 PDF 목록이 여기에 있다) */
  const rawOf = (k) => byKey[k]?.raw || null;
  /** 그 해 창에서 받은 행 (없으면 빈 배열) */
  const rowsOfYear = (k, y) => (byKey[k]?.rowsByYear instanceof Map ? byKey[k].rowsByYear.get(y) || [] : []);

  // 현금영수증·전자세금계산서는 기간을 지정할 수 없는 API라 기본 조회창(최근 90일) 응답만 온다.
  // 그래서 행 날짜로 연도를 나누고, 날짜가 비어 있는 행은 "최근 90일"이므로 올해로 본다.
  const cashSalesRows = rowsOf(resOf("cashSales"));
  const cashPurchaseRows = rowsOf(resOf("cashPurchase"));
  const salesRows = rowsOf(resOf("sales"));
  const purchaseRows = rowsOf(resOf("purchase"));
  const cashSalesByYear = sumWindowsByYear(byKey["cashSales"], CASH_AMT_KEYS, ["trsDt", "trsDtm"]);
  const cashPurchaseByYear = sumWindowsByYear(byKey["cashPurchase"], CASH_AMT_KEYS, ["trsDt", "trsDtm"]);
  const cashSalesCount = countByYear(cashSalesRows, ["trsDt", "trsDtm"]);
  const cashPurchaseCount = countByYear(cashPurchaseRows, ["trsDt", "trsDtm"]);
  const cashSalesTotal = sumByKey(cashSalesRows, CASH_AMT_KEYS);
  const cashPurchaseTotal = sumByKey(cashPurchaseRows, CASH_AMT_KEYS);
  const SALES_DATE_KEYS = ["wrtDt", "tmsnDt", "trsTermDt", "lsatSplDt", "etxivIsnDt", "isnDt"];
  const salesByYear = sumWindowsByYear(byKey["sales"], ETAX_AMT_KEYS, SALES_DATE_KEYS);
  const purchaseByYear = sumWindowsByYear(byKey["purchase"], ETAX_AMT_KEYS, SALES_DATE_KEYS);
  const salesCountByYear = countByYear(salesRows, SALES_DATE_KEYS);
  const purchaseCountByYear = countByYear(purchaseRows, SALES_DATE_KEYS);
  /** 연도별 숫자: 그 해 값 + (올해만) 날짜 없는 행 몫 */
  const yearAmt = (byYear, y, orphan = 0) => (byYear.get(y) || 0) + (y === years[0] ? orphan : 0);
  const yearCnt = (cnt, y) => (cnt.byYear.get(y) || 0) + (y === years[0] ? cnt.orphan : 0);

  // 부가세 신고서: 행의 stasAmt = 공급가액(과세표준). 음식점·소매업처럼 카드·배달 매출이
  // 대부분이라 전자세금계산서가 없는 업종은 이 값이 사실상 유일한 연매출 근거다.
  const vatRowsRaw = rowsOf(resOf("vatReturn"));
  // 정기·수정신고가 같이 오면 과세기간별로 마지막 접수분만 남긴다.
  const vatRows = keepLatestPerPeriod(vatRowsRaw, ["txnrmStrtDt", "txnrmEndDt", "stmnKndCd", "itrfCd"], ["frsRgtDtm", "rtnDt", "sbmsYm"]);
  const vatByYear = sumWindowsByYear(byKey["vatReturn"], VAT_BASE_KEYS, ["txnrmStrtDt", "txnrmEndDt", "rtnDt", "sbmsYm"]);

  const yearRows = years.map((y) => {
    const row = emptyYear(y);
    const sSum = { total: yearAmt(salesByYear.byYear, y, salesByYear.orphan || 0) };
    const pSum = { total: yearAmt(purchaseByYear.byYear, y, purchaseByYear.orphan || 0) };
    row.salesCount = yearCnt(salesCountByYear, y);
    row.purchaseCount = yearCnt(purchaseCountByYear, y);
    row.sales = sSum.total;
    row.purchases = pSum.total;
    row.salesAmountKey = salesByYear.key;
    row.purchaseAmountKey = purchaseByYear.key;
    row.cashSales = yearAmt(cashSalesByYear.byYear, y, cashSalesByYear.orphan || 0);
    row.cashPurchase = yearAmt(cashPurchaseByYear.byYear, y, cashPurchaseByYear.orphan || 0);
    row.vatBase = vatByYear.byYear.get(y) || 0; // 부가세 신고 공급가액
    row.salesStatus = resOf("sales")?.Status || null;
    row.purchaseStatus = resOf("purchase")?.Status || null;
    return row;
  });

  // 연도별 매출 = max(신고된 공급가액, 전자세금계산서+현금영수증)
  //  · 홈택스는 카드·배달 매출을 개별 내역으로 주지 않으므로, 신고 공급가액이 있는 해는
  //    그 값을 매출 근거로 쓰고(사업자가 직접 신고한 숫자), 없으면 거래자료 합계로 보충한다.
  for (const row of yearRows) {
    const etaxCash = (row.sales || 0) + (row.cashSales || 0);
    const declared = row.vatBase || 0;
    row.revenue = Math.max(etaxCash, declared);
    row.revenueSource = declared > etaxCash ? "vatReturn" : etaxCash > 0 ? "etaxCash" : null;
  }

  const salesTotal = yearRows.reduce((a, r) => a + (r.revenue || 0), 0);
  const purchaseTotal = yearRows.reduce((a, r) => a + (r.purchases || 0), 0);

  // 납부서: 납부금액(ogntxSbtrPmtTxamt)을 연도별로 합산하고 PDF 동봉 여부를 기록
  const taxDocs = {};
  const taxByYear = new Map();
  let taxPaidTotal = 0;
  for (const [key, label] of [
    ["napbuIncome", "종합소득세 납부서"],
    ["napbuVat", "부가가치세 납부서"],
    ["napbuWht", "원천세 납부서"]
  ]) {
    const res = resOf(key);
    const rows = rowsOf(res);
    const paid = sumByKey(rows, NAPBU_AMT_KEYS);
    const byYear = sumWindowsByYear(byKey[key], NAPBU_AMT_KEYS, ["rtnDt", "sbmsYm", "txnrmStrtDt", "pymnYm"]);
    taxDocs[key] = {
      label,
      status: res?.Status || null,
      errorCode: res?.ErrorCode ?? null,
      message: cleanMessage(res?.TargetMessage || res?.Message) || null,
      count: rows.length,
      amount: paid.total,
      amountKey: paid.key,
      byYear: Object.fromEntries(byYear.byYear),
      hasPdf: hasPdf(rawOf(key) || res)
    };
    taxPaidTotal += paid.total;
    for (const [y, v] of byYear.byYear) taxByYear.set(y, (taxByYear.get(y) || 0) + v);
  }
  for (const row of yearRows) row.taxPaid = taxByYear.get(row.year) || 0;

  /* 종합소득세 신고서를 **귀속연도**로 다시 묶는다 (2026-12-11.02)
   *  종소세 신고는 보통 다음 해 5월에 이뤄진다 ➜ 조회 연도창(2026)에 2025 귀속 신고서가 들어온다.
   *  예전에는 창 연도 그대로 표에 붙여 2025 귀속 신고서가 2026행에 앉고 2025행은 0으로 보였다.
   *  행의 과세기간(txnrmStrtDt/EndDt)·신고연월로 귀속연도를 계산해 따로 합산한다. */
  const ATTR_DATE_KEYS = ["txnrmEndDt", "txnrmStrtDt", "sbmsYm", "rtnDt", "pymnYm", "txnrmYm"];
  const incomeRowsAll = rowsOf(resOf("incomeReturn"));
  const incomeByAttrYear = new Map();
  for (const r of incomeRowsAll) {
    const y = yearOfRow(lowerMap(r), ATTR_DATE_KEYS);
    if (!y) continue;
    const acc = incomeByAttrYear.get(y) || { year: y, rows: 0, taxBase: 0, determinedTax: 0, paidTax: 0 };
    acc.rows += 1;
    acc.taxBase += toNum(lowerGet(r, "stasAmt")) || 0;
    acc.determinedTax += toNum(lowerGet(r, "dcsTxamt")) || 0;
    acc.paidTax += toNum(lowerGet(r, "ogntxSbtrPmtTxamt")) || toNum(lowerGet(r, "ogntxSbtrScpmTxamt")) || 0;
    incomeByAttrYear.set(y, acc);
  }
  for (const row of yearRows) {
    const a = incomeByAttrYear.get(row.year);
    row.incomeRows = a ? a.rows : 0;
    row.incomeTaxBase = a ? a.taxBase : 0;
    row.incomeDetermined = a ? a.determinedTax : 0;
    row.incomePaid = a ? a.paidTax : 0;
  }

  // 신고도움: 기장의무·경비율 + 홈택스 세션의 사업자 정보(상호·사업자번호·상태·폐업일)
  const helpRes = resOf("help");
  const help = summarizeIncomeTaxHelp(helpRes, nowYear);
  // 이월세액(이월결손금·결손금 소급공제) 여부 — 있음/없음/확인불가
  const carryoverTax = summarizeCarryover(helpRes);

  const payrollRows = rowsOf(resOf("payroll"));
  const payrollTotal = sumByKey(payrollRows, ["JigeubGeumAk", "TotalAmount", "SumAmount", "Amount"]).total;

  const diagnostics = results.map((r) => {
    const w = Array.isArray(r.windows) ? r.windows : [];
    const failedWindows = w.filter((x) => !x.ok);
    return {
      key: r.group.key,
      label: r.group.label,
      path: r.group.path,
      optional: Boolean(r.group.optional),
      ok: Boolean(r.ok),
      http: r.res?._http ?? null,
      status: r.res?.Status || null,
      errorCode: r.res?.ErrorCode ?? null,
      message: cleanMessage(r.res?.TargetMessage || r.res?.Message) || null,
      // 기간별 조회 결과 — 비고/진단에 "몇 개 기간이 거부됐는지"를 남기기 위해 요약만 보낸다.
      windows: w.length,
      okWindows: w.filter((x) => x.ok).length,
      failedWindows: failedWindows.slice(0, 6).map((x) => ({ year: x.year, errorCode: x.errorCode, message: x.message })),
      // 연도창별 행 수 — 다음에 문제가 생겨도 "어느 해만 빠졌는지"를 진단만 보고 알 수 있게 한다.
      windowRows: w.slice(0, 8).map((x) => ({ y: x.year, ok: x.ok ? 1 : 0, rows: x.rows || 0, ...(x.noData ? { nd: 1 } : {}) })),
      dateFallback: Boolean(r.dateFallback),
      emptyRetried: Boolean(r.emptyRetried),
      // 홈택스가 "조회된 데이터가 없습니다"로 답한 항목 — 오류가 아니라 자료·권한 문제다.
      noData: Boolean(r.noData) || isNoDataLike(r.res),
      noDataRetrySkipped: Boolean(r.noDataRetrySkipped),
      partial: Boolean(r.partial) || (w.length > 0 && w.filter((x) => x.ok).length < w.length && !r.dateFallback),
      calls: r.calls ?? null,
      attempts: r.attempts ?? null,
      skipped: Boolean(r.skipped),
      empty: Boolean(r.emptyLike),
      rows: r.rows ?? rowsOf(r.res).length,
      keys: r.sampleKeys || null,
      identityRetry: r.identityRetry || null,
      // 응답 모양은 0건일 때뿐 아니라 항상 남긴다(행이 왔는데 왜 못 읽었는지 추적용).
      shape: describeHometaxShape(r.res)
    };
  });

  const notes = buildHometaxNotes(diagnostics, { nowYear });
  const diagLine = buildHometaxDiagLine(diagnostics);
  const diagReport = buildHometaxDiagReport(diagnostics);
  /** 결과 화면·시트가 "무엇이 비었고 왜 비었는지" 바로 보여줄 수 있게 따로 모은다 */
  const dataGaps = diagnostics
    .filter((d2) => {
      if (d2.skipped) return false;
      if (d2.key === "help") return false; // 신고도움은 행 목록이 아니라 요약 응답이다
      if (d2.optional) return false; // 지급명세서 등 선택 항목의 0건은 보고 대상이 아니다
      if (d2.noData) return true;
      if (d2.ok) return (d2.rows || 0) === 0;
      return !d2.empty;
    })
    .map((d2) => ({
      key: d2.key,
      label: d2.label,
      status: d2.status || null,
      rows: d2.rows || 0,
      noData: Boolean(d2.noData),
      errorCode: d2.errorCode ?? null,
      message: d2.message || null,
      shape: d2.shape || null
    }));

  // ── 비공개 정밀 수집(detailMode) 상세 ──────────────────────────────
  //  영업용 호출(opts.detailMode 없음)은 detail === null 이며 응답 키도 늘지 않는다.
  const detail = opts.detailMode
    ? buildDetailBundle({
        years,
        byKey,
        rowsOfYear,
        resOf,
        taxDocs,
        bizSummary: opts.bizSummary || null,
        bizSource: opts.bizSource || null,
        bizStatus: opts.bizStatus || null,
        wanted: bizNo,
        identityUsed: Boolean(identityNo)
      })
    : null;

  return {
    ok: true,
    years: yearRows,
    salesTotal,
    purchaseTotal,
    cash: {
      sales: cashSalesTotal.total,
      purchase: cashPurchaseTotal.total,
      salesCount: cashSalesRows.length,
      purchaseCount: cashPurchaseRows.length,
      amountKey: cashSalesTotal.key
    },
    vatReturn: {
      status: resOf("vatReturn")?.Status || null,
      count: vatRows.length,
      amountKey: vatByYear.key,
      total: [...vatByYear.byYear.values()].reduce((a, b) => a + b, 0)
    },
    taxDocs,
    taxPaidTotal,
    napbuIdentityRetry: identityRetry, // 종소세 납부서 주민번호 보완 조회 결과(내부 진단용)
    help,
    carryoverTax,
    payroll: {
      count: payrollRows.length,
      total: payrollTotal,
      status: resOf("payroll")?.Status || null,
      available: resOf("payroll")?.Status === "OK"
    },
    summary: {
      total: diagnostics.length,
      ok: diagnostics.filter((d) => d.ok).length,
      failed: diagnostics.filter((d) => !d.ok && !d.empty).length,
      empty: diagnostics.filter((d) => d.empty).length
    },
    diagnostics,
    diagLine,
    diagReport,
    dataGaps,
    detail,
    notes
  };
}

/**
 * 이월세액(이월결손금·이월세액공제·결손금 소급공제 등) 흔적을 종합소득세 신고도움 응답에서 찾는다.
 *  · 홈택스 응답 필드 코드는 공개 문서가 없어 두 갈래로만 판단한다.
 *     (a) 항목 이름(한글)에 이월·결손 관련 표현이 있는 값
 *     (b) 금액 코드 dficRtroRfndTxamt (결손금 소급환급세액)
 *  · 근거를 못 찾으면 "none" 이라 단정하지 않고 "unknown"(세무사 확인 필요)으로 둔다 —
 *    없는 것을 없다고 적으면 상담에서 놓친다.
 */
const CARRYOVER_TEXT_RE = /이월\s*결손|결손금\s*(이월|공제|소급)|이월\s*세액|이월\s*공제|소급\s*공제/;
const CARRYOVER_AMOUNT_KEYS = ["dficRtroRfndTxamt"];

function summarizeCarryover(res) {
  if (!res) return { status: "unknown", amount: null, items: [], note: "신고도움 응답 없음" };
  if (res.Status !== "OK") return { status: "unknown", amount: null, items: [], note: "신고도움 조회 실패" };

  const items = [];
  const walk = (node, depth) => {
    if (!node || typeof node !== "object" || depth > 6 || items.length >= 6) return;
    for (const [k, v] of Object.entries(node)) {
      if (typeof v === "string") {
        if (CARRYOVER_TEXT_RE.test(v)) items.push({ key: k, label: v.slice(0, 40) });
      } else if (v && typeof v === "object") {
        walk(v, depth + 1);
      }
    }
  };
  walk(res, 0);

  let amount = null;
  for (const want of CARRYOVER_AMOUNT_KEYS) {
    let found = null;
    const dig = (node, depth) => {
      if (found !== null || !node || typeof node !== "object" || depth > 6) return;
      for (const [k, v] of Object.entries(node)) {
        if (k.toLowerCase() === want.toLowerCase()) {
          const n = toNum(v);
          if (n !== null) { found = n; return; }
        }
        if (v && typeof v === "object") dig(v, depth + 1);
      }
    };
    dig(res, 0);
    if (found !== null && found !== 0) amount = (amount || 0) + found;
  }

  if (items.length || (amount && amount > 0)) {
    return {
      status: "present",
      amount: amount && amount > 0 ? amount : null,
      items: items.slice(0, 5),
      note: "종합소득세 신고도움 응답에서 이월 관련 항목을 확인했습니다."
    };
  }
  return { status: "none", amount: null, items: [], note: "신고도움 응답에 이월 관련 항목이 없습니다." };
}

/** 종합소득세 신고도움 응답 정리 — 기장의무·경비율·사업자 상태 */
function summarizeIncomeTaxHelp(res, nowYear) {
  if (!res || res.Status !== "OK") return null;
  const session = pickDeep(res, "SessionMap") || {};
  const icm = pickDeep(res, "bmanIcmKndInqrList");
  const first = Array.isArray(icm) ? icm[0] : icm && typeof icm === "object" ? icm : null;
  const sm = lowerMap(session);
  const f = lowerMap(first);
  const pick = (m, keys) => {
    for (const k of keys) {
      const v = textOf(m[String(k).toLowerCase()]);
      if (v) return v;
    }
    return null;
  };
  const out = {
    year: String(nowYear - 1),
    bookingDuty: pick(f, ["bkpDutyClCdNm"]),
    expenseRate: pick(f, ["baseXpsrtGnrlRte", "smplXpsrtGnrlRte", "baseXpsrtMhRte"]),
    taxGuideType: pick(f, ["gdncKndCdNm", "gdncTypeCd"]),
    bizName: pick(sm, ["txprNm", "tnmNm"]),
    bizNo: pick(sm, ["tin", "txprDscmNo"]),
    bizStatusCd: pick(sm, ["bmanStatCd"]),
    closedDate: dateText(sm["cfbdt"]),
    addr: pick(sm, ["adr"]),
    hasPdf: hasPdf(res)
  };
  return Object.values(out).some((v) => v && v !== String(nowYear - 1)) ? out : null;
}

/* ------------------------------------------------------------------ */
/* 예상 환급액 산출 (조세특례제한법 기준, 만원 단위)                      */
/* ------------------------------------------------------------------ */

const CREDIT = {
  // 통합고용세액공제(2024~) 중소기업 1인당 공제 (만원, 1년차 기준)
  youth: { metro: 1450, nonMetro: 1550 },
  general: { metro: 850, nonMetro: 950 },
  // 사회보험료 세액공제(중소기업) 1인당 (만원)
  socialYouth: 220,
  socialGeneral: 110,
  // 노란우산공제 소득공제 한도(만원) & 최소 세율 가정
  noranLimit: 500
};

/**
 * 납부세액이 확인되지 않았을 때의 보수적 상한 (만원).
 *
 * 왜 필요한가: 환급은 **납부한 세금을 돌려받는 것**이라 납부세액이 확인되지 않으면
 * 실제 환급 가능액의 근거가 없다. 그런데 공제 항목만으로 계산하면 직원 5명 기준
 * 2,880만~4,943만 원처럼 수천만 원이 찍혀 고객 기대를 과장했다(2026-12-10 사용자 요청:
 * "큰 금액보다는 낮은 금액으로 보여지게").
 *  · 근로자 인원이 확인된 경우: 1인당 50만~100만 원, 최대 500만 원
 *  · 인원도 확인되지 않은 경우: 기본 100만~300만 원
 *  · 실제 납부세액이 확인되면(taxPaidTotal > 0) 이 상한은 쓰지 않고 납부세액 상한을 쓴다.
 */
const UNVERIFIED_CAP = {
  perEmployeeMin: 50,
  perEmployeeMax: 100,
  baseMin: 100,
  baseMax: 300,
  hardMax: 500
};

/**
 * 예상 환급액 구간(만원) — 고객에게 보여 줄 깔끔한 버킷.
 *
 * 왜 묶나: `약 250만원 ~ 500만원` 처럼 하한을 정밀하게 쓰면 "정확히 계산된 금액"으로 읽혀
 * 나중에 다르면 신뢰를 잃는다. 환급액은 세무사 검토로 확정되는 추정값이므로
 * 100·300·500·1,000·2,000만 원 경계의 굵은 구간으로만 보여 준다.
 */
const REFUND_BRACKETS = [
  { upTo: 100, label: "추가 검토 필요" },
  { upTo: 300, label: "100~300만 원" },
  { upTo: 500, label: "300~500만 원" },
  { upTo: 1000, label: "500~1,000만 원" },
  { upTo: 2000, label: "1,000~2,000만 원" },
  { upTo: Infinity, label: "2,000만 원 이상" }
];

/** 금액(만원) 하나가 속하는 구간 번호 (0 = 100만 원 미만 · 추가 검토 필요)
 *  상한을 포함한다: 100 → 100~300, 500 → 300~500, 2,000 → 1,000~2,000.
 *  (예상 환급이 딱 500만 원인데 "500~1,000만 원"으로 올려 읽히지 않게)
 */
function refundBracketIndex(man) {
  const v = Math.max(0, Number(man) || 0);
  if (v < REFUND_BRACKETS[0].upTo) return 0;
  for (let i = 1; i < REFUND_BRACKETS.length; i++) {
    if (v <= REFUND_BRACKETS[i].upTo) return i;
  }
  return REFUND_BRACKETS.length - 1;
}

/** 금액(만원) 하나의 구간 라벨 */
function refundBracketLabel(man) {
  return REFUND_BRACKETS[refundBracketIndex(man)].label;
}

/**
 * 예상 환급 범위(만원) → 구간 라벨.  예) (250, 500) → "300~500만 원"
 *  · max 가 100만 원 미만이면 금액을 말하지 않고 "추가 검토 필요".
 *  · 기본은 max 가 속한 버킷 하나로 답한다(굵고 깔끔한 구간).
 *  · min·max 가 **두 버킷 이상** 벌어지면 min 이 속한 버킷의 아래쪽 경계부터 넓혀 잡는다
 *    (예: 100~800 → "100~1,000만 원"). 한 버킷 차이는 그냥 위 버킷으로 답해 문구를 단순하게 둔다.
 */
function formatRefundBracket(minMan, maxMan) {
  const mx = Math.max(0, Number(maxMan) || 0);
  const mn = Math.max(0, Number(minMan) || 0);
  const hi = refundBracketIndex(mx);
  if (hi === 0) return REFUND_BRACKETS[0].label;
  const lo = refundBracketIndex(mn);
  if (lo >= hi) return REFUND_BRACKETS[hi].label;
  // 상단 구간(2,000만 원 이상)은 위가 열린 대신 아래가 곧 2,000만 원이므로
  // min 이 더 아래 구간에서 시작하면 그 구간의 시작부터 "…만 원 이상"으로 내려 잡는다.
  // (1,670~2,500 인데 "2,000만 원 이상"이라고 하면 1,670을 받은 사람에게 과장이 된다)
  if (hi === REFUND_BRACKETS.length - 1) {
    if (lo === 0) return REFUND_BRACKETS[hi].label; // 하한이 100만 원 미만이면 상단 구간 그대로
    return REFUND_BRACKETS[lo].label.split("~")[0] + "만 원 이상";
  }
  if (lo === 0 || hi - lo < 2) return REFUND_BRACKETS[hi].label;
  return REFUND_BRACKETS[lo].label.split("~")[0] + "~" + REFUND_BRACKETS[hi].label.split("~")[1];
}

/**
 * "환급 가능 여부" 한 줄. 화면 맨 위에 굵게 보이는 문구다.
 *  · max 100만 원 미만: 환급액을 말할 근거가 없다 → false + "세무사 정밀 검토 대상"
 *    (조회 자료 자체가 없으면 "자료 부족 · 정밀 검토 필요")
 *  · 300만 원 이상이고 보수적 상한이 아니면 → "환급 가능성 높음"
 *  · 그 밖에 금액이 잡히면 → "환급 가능 · 세무사 정밀 검토"
 */
function refundEligibilityOf(minMan, maxMan, opts) {
  const mx = Math.max(0, Number(maxMan) || 0);
  const conservative = Boolean(opts && opts.conservative);
  const noData = Boolean(opts && opts.noData);
  if (mx < 100) {
    return {
      refundPossible: false,
      eligibilityLabel: noData ? "자료 부족 · 정밀 검토 필요" : "세무사 정밀 검토 대상"
    };
  }
  if (mx >= 300 && !conservative) {
    return { refundPossible: true, eligibilityLabel: "환급 가능성 높음" };
  }
  return { refundPossible: true, eligibilityLabel: "환급 가능 · 세무사 정밀 검토" };
}

function estimateRefund({ years, taxPaidTotal, employees, youthEmployees, metro, cashSales }) {
  const lines = [];
  let min = 0;
  let max = 0;

  // 연도행에 revenue(신고 공급가액/거래자료 중 큰 값)가 있으면 그것을 쓴다 —
  // cashSales 를 또 더하면 이중 계산이 된다.
  const hasRevenue = years.some((y) => y && y.revenue !== undefined && y.revenue !== null);
  const salesTotal = years.reduce((a, y) => a + (Number(y.revenue) || 0), 0) + (hasRevenue ? 0 : Number(cashSales) || 0);
  const purchaseTotal = years.reduce((a, y) => a + (y.purchases || 0), 0);

  // 수집된 자료가 전혀 없으면 금액을 만들지 않는다.
  if (!(salesTotal > 0) && !(taxPaidTotal > 0) && !(employees > 0)) {
    const eligNone = refundEligibilityOf(0, 0, { noData: true, conservative: false });
    return {
      min: 0,
      max: 0,
      lines: [],
      salesTotal,
      purchaseTotal,
      conservative: false,
      notice: "",
      refundPossible: eligNone.refundPossible,
      eligibilityLabel: eligNone.eligibilityLabel,
      bracketLabel: formatRefundBracket(0, 0),
      basis: { employees: employees ?? null, youthEmployees: youthEmployees ?? null, taxPaidTotal, cashSales: Number(cashSales) || 0, metro: Boolean(metro) }
    };
  }

  if (employees && employees > 0) {
    const y = Math.min(youthEmployees || 0, employees);
    const g = Math.max(employees - y, 0);
    const empUnitMin = y * (metro ? CREDIT.youth.metro : CREDIT.youth.nonMetro) + g * (metro ? CREDIT.general.metro : CREDIT.general.nonMetro);
    lines.push({
      label: "통합고용세액공제",
      min: Math.round(empUnitMin * 0.6),
      max: Math.round(empUnitMin * 1.0),
      note: `청년 ${y}명 · 그 외 ${g}명 (1인당 ${metro ? "수도권" : "지방"} 기준)`
    });
    const social = y * CREDIT.socialYouth + g * CREDIT.socialGeneral;
    lines.push({ label: "사회보험료 세액공제", min: Math.round(social * 0.6), max: social, note: "고용보험료·산재보험료 납부분 기준" });
  }

  // 노란우산공제·연금계좌 등 소득공제성 항목은 인원과 무관하게 최소 여지로 제시
  lines.push({
    label: "노란우산공제·연금계좌 등 소득공제 누락분",
    min: 0,
    max: Math.round(CREDIT.noranLimit * 0.22 * 1.3),
    note: "가입 여부 확인 후 확정 (미가입 시 공제 불가)"
  });

  for (const l of lines) {
    min += l.min;
    max += l.max;
  }

  // 실제 납부세액을 넘는 환급은 불가능하므로 상한을 납부세액으로 제한
  // (min·max 는 만원 단위, taxPaidTotal 은 원 단위 — 단위를 맞춰야 상한이 걸린다)
  const paidMan = Number(taxPaidTotal) > 0 ? Math.round(Number(taxPaidTotal) / 10000) : 0;
  let conservative = false;
  let notice = "";

  if (paidMan > 0) {
    // ① 납부세액이 확인된 경우: 납부한 세금 안에서만. (돌려받을 수 있는 최대치가 곧 납부세액)
    min = Math.min(min, Math.round(paidMan * 0.9));
    max = Math.min(max, paidMan);
  } else if (max > 0) {
    // ② 납부세액이 확인되지 않은 경우: 공제 항목만으로 계산한 수천만 원은 근거가 없다.
    //    → 보수적 상한(1인당 50만~100만 원, 최대 500만 원 / 인원 미확인 시 100만~300만 원).
    const empN = Math.max(0, Math.floor(Number(employees) || 0));
    const capMin = empN > 0 ? Math.min(empN * UNVERIFIED_CAP.perEmployeeMin, UNVERIFIED_CAP.baseMax) : UNVERIFIED_CAP.baseMin;
    const capMax = empN > 0
      ? Math.min(empN * UNVERIFIED_CAP.perEmployeeMax, UNVERIFIED_CAP.hardMax)
      : UNVERIFIED_CAP.baseMax;
    min = Math.min(min, capMin);
    max = Math.min(max, capMax);
    min = Math.min(min, max);
    conservative = true;
    notice = "납부세액 미확인으로 보수적 최소 기준을 반영했습니다(실제 납부세액 확인 후 변동).";
    lines.push({
      label: "보수적 기준 상한 적용",
      min: 0,
      max: 0,
      note: `납부세액이 확인되지 않아 ${empN > 0 ? `근로자 ${empN}명 · 1인당 ${UNVERIFIED_CAP.perEmployeeMin}만~${UNVERIFIED_CAP.perEmployeeMax}만 원, 최대 ${UNVERIFIED_CAP.hardMax}만 원` : `${UNVERIFIED_CAP.baseMin}만~${UNVERIFIED_CAP.baseMax}만 원`}으로 제한`
    });
  }

  if (max === 0 && salesTotal > 0 && paidMan > 0) {
    // 데이터는 있으나 공제 항목을 특정할 수 없는 경우: 규모 기반 참고 구간
    // (납부세액이 확인되지 않으면 환급액을 만들어 내지 않는다 — 납부하지 않은 세금은 돌려받을 수 없다)
    const base = Math.round(Math.max(50, Math.min(300, (salesTotal / 100000000) * 8)));
    min = base;
    max = Math.round(base * 2.2);
    lines.push({ label: "규모 기반 참고 구간", min, max, note: "사업 규모만 반영한 참고값" });
  }

  const elig = refundEligibilityOf(min, max, { conservative });
  return {
    min,
    max,
    lines,
    salesTotal,
    purchaseTotal,
    conservative,
    notice,
    // 화면 요약용 (2026-12-10.20) — "환급 가능 여부 + 대략적 금액 구간"
    refundPossible: elig.refundPossible,
    eligibilityLabel: elig.eligibilityLabel,
    bracketLabel: formatRefundBracket(min, max),
    basis: {
      employees: employees ?? null,
      youthEmployees: youthEmployees ?? null,
      taxPaidTotal,
      cashSales: Number(cashSales) || 0,
      metro: Boolean(metro)
    }
  };
}

/* ------------------------------------------------------------------ */
/* 고용·산재토탈서비스 (2단계)                                          */
/* ------------------------------------------------------------------ */

/**
 * 고용·산재토탈서비스 — 틸코 공식 v2.0 규격.
 * (2026-12-10 데모 페이지 "Json 형식으로 보기" 원문으로 확정. 이전 문서 요약의
 *  "Auth 전 필드 암호화" 표기는 잘못된 안내였다 — 실제 요청 템플릿은 아래와 같다.)
 *
 *  SimpleAuthRequest   { IdentityNumber:ENC, PrivateAuthType, UserName:ENC, UserCellphoneNumber:ENC }   (평면)
 *  LoginCheck          { Auth: { IdentityNumber:ENC, PrivateAuthType, UserName:ENC, UserCellphoneNumber:ENC,
 *                                Token, CxId, TxId, ReqTxId }, UserGroupFlag, IndividualFlag }
 *  SelectGeunrojaGyIryeok { Auth: {…}, BusinessNumber, UserGroupFlag, IndividualFlag,
 *                                GwanriNo, BoheomFg, GyStatusCd, GeunrojaNm, GeunrojaRgNo:ENC }
 *  SelectBosuJeopsuList   { Auth: {…}, BusinessNumber, UserGroupFlag, IndividualFlag, BoheomYear, GwanriNo }
 *
 * 핵심 두 가지
 *  1) Auth 객체에는 신원(주민번호·성명·휴대폰)과 간편인증 토큰만 들어간다.
 *     UserGroupFlag·IndividualFlag·BusinessNumber·BoheomYear 등은 Auth 밖 최상위 필드다.
 *  2) 암호화 대상은 IdentityNumber·UserName·UserCellphoneNumber 뿐이다.
 *     PrivateAuthType·토큰·플래그·사업자번호·보험구분은 평문으로 보낸다.
 *     (암호문을 평문 자리에 넣으면 틸코가 HTTP 500 "An error has occurred." 로 끊는다.)
 *
 * 로그인 대상은 사업장(1), 주체는 대표자(1)를 기본으로 한다(개인사업자 자가조회).
 * reqBody 에 userGroupFlag / individualFlag / gwanriNo 를 넣으면 그 값이 우선한다.
 */
function comwelFlags(body) {
  return {
    group: String(body.userGroupFlag || "1"),
    individual: String(body.individualFlag || "1")
  };
}

/**
 * 근로자별 요약 — 성명 · 입사일(고용/산재 취득일) · 퇴사일(상실일) · 고용상태.
 * 응답 필드(work/tilko/docs/geu.html 실측):
 *   GEUNROJA_NM, GYB_JAGYEOK_CHWIDEUK_DT/SJB_JAGYEOK_CHWIDEUK_DT(취득=입사),
 *   GYB_JAGYEOK_SANGSIL_DT/SJB_JAGYEOK_SANGSIL_DT(상실=퇴사, 재직 중이면 공란), GY_STATUS_NM
 *  · 주민등록번호는 절대 담지 않는다(개인식별값). 이름은 표시용으로만 쓰고,
 *    중복 제거 열쇠로만 내부에서 이름+주민번호를 쓴다.
 */
function normalizeWorkDate(v) {
  const s = String(v || "").trim();
  if (!s) return "";
  const m = s.match(/(\d{4})[-./]?(\d{2})[-./]?(\d{2})/);
  if (!m) return "";
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (!(y >= 1950 && y <= 2100) || mo < 1 || mo > 12 || d < 1 || d > 31) return "";
  return `${String(y).slice(2)}.${m[2]}.${m[3]}`;
}

function buildWorkerSummary(rowSets, ownerName) {
  const owner = String(ownerName || "").replace(/\s+/g, "");
  const byKey = new Map();
  for (const rows of rowSets || []) {
    for (const row of rows || []) {
      const m = lowerMap(row);
      const nm = textOf(m["geunroja_nm"]) || textOf(m["geunrojanm"]) || textOf(m["nm"]);
      if (!nm) continue;
      if (owner && nm.replace(/\s+/g, "") === owner) continue; // 대표자 본인 제외
      if (isExcludedEmployeeName(nm)) continue; // “일용근로자” 같은 분류명은 근로자 목록에서도 뺀다
      const rg = textOf(m["geunroja_rgno"]) || textOf(m["geunrojar_gno"]) || textOf(m["rgno"]) || "";
      const key = nm + "|" + rg;
      const hire =
        normalizeWorkDate(m["gyb_jagyeok_chwideuk_dt"]) ||
        normalizeWorkDate(m["sjb_jagyeok_chwideuk_dt"]) ||
        normalizeWorkDate(m["gyb_jeongeun_dt"]) ||
        "";
      const leave =
        normalizeWorkDate(m["gyb_jagyeok_sangsil_dt"]) || normalizeWorkDate(m["sjb_jagyeok_sangsil_dt"]) || "";
      const status = textOf(m["gy_status_nm"]) || "";
      const prev = byKey.get(key) || { name: nm, hire: "", leave: "", status: "" };
      if (hire && (!prev.hire || hire < prev.hire)) prev.hire = hire; // 가장 이른 취득일 = 입사
      if (leave && (!prev.leave || leave > prev.leave)) prev.leave = leave; // 가장 늦은 상실일 = 퇴사
      if (status) prev.status = status;
      byKey.set(key, prev);
    }
  }
  return [...byKey.values()]
    .map((w) => ({
      name: w.name,
      hireDate: w.hire || null,
      leaveDate: w.leave || null,
      // 상실일이 없으면 재직 중으로 본다(고용산재 응답의 뜻).
      status: w.status || (w.leave ? "퇴사" : "재직")
    }))
    .sort((a, b) => String(a.hireDate || "99").localeCompare(String(b.hireDate || "99")) || a.name.localeCompare(b.name));
}

/** 근로자 요약을 시트 한 칼에 넣을 한 줄로 만든다: 홍길동(23.03.01~재직), 김철수(22.05.10~24.08.31) */
function workerSummaryText(list, limit = 20) {
  if (!Array.isArray(list) || !list.length) return "";
  const parts = list.slice(0, limit).map((w) => {
    const period = w.leaveDate ? `${w.hireDate || "?"}~${w.leaveDate}` : w.hireDate ? `${w.hireDate}~재직` : "";
    return period ? `${w.name}(${period})` : w.name;
  });
  if (list.length > limit) parts.push(`외 ${list.length - limit}명`);
  return parts.join(", ");
}

/**
 * 근로자 성명 자리에 사람 이름 대신 들어오는 비상시·임시직 명칭.
 *  · 고용·산재 명세에는 “일용근로자”, “그밖의근로자”, “기타근로자” 같은 **분류명**이 성명란에
 *    들어오는 경우가 있고, 이를 사람 수로 세면 통합고용세액공제 인원이 부푼다.
 *    (일용·단시간 근로자는 상시근로자 수 산정에서 사실상 제외된다.)
 *  · 공백을 지우고, “일용근로자(3명)”·“일용근로자1” 같은 꾸밈을 떼어낸 뒤 **정확히** 그 명칭인지 본다.
 *    (김일용 같은 실제 이름을 잘못 빼지 않도록 부분 일치로 보지 않는다.)
 */
const EXCLUDED_EMPLOYEE_NAME_LABELS = new Set([
  "일용근로자", "일용근로", "일용직", "일용",
  "그밖의근로자", "그밖의근로", "그밖의",
  "기타근로자", "기타근로", "기타직",
  "단시간근로자", "단시간근로", "단시간",
  "아르바이트", "알바",
  "임시근로자", "임시직", "비상시근로자", "비상근로자"
]);
function isExcludedEmployeeName(name) {
  let n = String(name == null ? "" : name).replace(/\s+/g, "");
  if (!n) return false;
  if (EXCLUDED_EMPLOYEE_NAME_LABELS.has(n)) return true;
  // 괄호·대괄호 설명과 끝자리 숫자를 떼고 다시 본다(“일용근로자(3명)”, “일용근로자1”).
  n = n.replace(/[\(（\[][^\)）\]]*[\)）\]]/g, "").replace(/[0-9]+$/, "");
  return EXCLUDED_EMPLOYEE_NAME_LABELS.has(n);
}

/** 명세에서 제외한 비상시·임시직 명칭(참고용 — 세액공제 인원에는 넣지 않는다) */
function countExcludedEmployeeNames(rowSets) {
  const seen = new Set();
  for (const rows of rowSets || []) {
    for (const row of rows || []) {
      const m = lowerMap(row);
      const nm = textOf(m["geunroja_nm"]) || textOf(m["geunrojanm"]) || textOf(m["nm"]) || null;
      if (nm && isExcludedEmployeeName(nm)) seen.add(nm.replace(/\s+/g, ""));
    }
  }
  return seen.size;
}

/**
 * 근로자 목록(근로자고용정보 + 보수총액 명세)에서 사람을 세어 중복을 제거한다.
 *  - 이름(NM / GEUNROJA_NM) + 주민번호(RGNO / GEUNROJA_RGNO) 기준
 *  - 간편인증 성명과 같은 행(대표자 본인)은 근로자가 아니므로 뺀다.
 *  - “일용근로자·그밖의근로자·기타근로자” 같은 분류명(사람 이름이 아님)도 뺀다 — 공제 과장 방지.
 *  - 5개년 보수총액 명세를 모두 넣으면 “5년 동안 이 사업장에 신고된 사람”이 된다.
 */
function countDistinctEmployees(rowSets, ownerName) {
  const owner = String(ownerName || "").replace(/\s+/g, "");
  const seen = new Set();
  for (const rows of rowSets || []) {
    for (const row of rows || []) {
      const m = lowerMap(row);
      const nm = textOf(m["geunroja_nm"]) || textOf(m["geunrojanm"]) || textOf(m["nm"]) || null;
      if (!nm) continue;
      if (owner && nm.replace(/\s+/g, "") === owner) continue;
      if (isExcludedEmployeeName(nm)) continue; // 일용·기타 등 분류명은 사람 수에서 뺀다
      const rg = textOf(m["geunroja_rgno"]) || textOf(m["rgno"]) || "";
      seen.add(nm + "|" + rg);
    }
  }
  return seen.size;
}

/** 빈 값은 아예 보내지 않는다(틸코가 빈 문자열도 파라미터로 읽는다) */
function plainFields(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined && v !== null && v !== "") out[k] = String(v);
  }
  return out;
}

/**
 * 빈 문자열도 그대로 보낸다 — 필드를 **생략**하면 틸코 C# 백엔드가 널 참조로 죽는다.
 * (2026-12-10 16:23 프로브: `GwanriNo` 생략 → `ErrorCode 7701001`
 *  "개체 참조가 개체의 인스턴스로 설정되지 않았습니다." / `GwanriNo: ""` → 정상 규격 통과)
 * undefined·null 만 건너뛴다.
 */
function explicitFields(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (v === undefined || v === null) continue;
    out[k] = String(v);
  }
  return out;
}

/**
 * v2.0 공통 요청 본문: Auth(신원 암호화 + 토큰 평문) + 최상위 조건 필드.
 *
 * ⚠ 2026-12-10 실측 정정: 최상위 `BusinessNumber` 는 **AES 암호문**이어야 한다.
 *   평문 사업자번호를 넣으면 두 데이터 API(SelectGeunrojaGyIryeok / SelectBosuJeopsuList)가
 *   HTTP 500 "An error has occurred." 로 즉시 끊긴다(포인트 차감 없음) — 실제로 12:13 실테스트가
 *   이 값 때문에 데이터 호출 전부 실패했다. 같은 본문에서 BusinessNumber 만 암호화하면
 *   HTTP 500 이 사라지고 정상 응답 경로(200 · 틸코 오류 코드)로 들어간다.
 *   반면 `UserGroupFlag`·`IndividualFlag`·`BoheomFg`·`GyStatusCd`·`BoheomYear` 는 평문이 정상이다
 *   (평문으로 보내도 500 이 나지 않음).
 *   `GwanriNo`(관리번호)는 **평문**이며 빈 값이어도 키를 반드시 보낸다(생략 시 7701001) — 아래 extraExplicit 참고.
 */
async function comwelPayload(aesKey, body, extraPlain = {}, extraEnc = {}, extraExplicit = {}) {
  const { group, individual } = comwelFlags(body);
  const auth = {
    ...(await encryptFields(
      {
        IdentityNumber: identityNumberOf(body) || digits(body.jumin),
        UserName: body.userName,
        UserCellphoneNumber: digits(body.phone)
      },
      aesKey
    )),
    ...plainFields({
      PrivateAuthType: String(body.authType ?? "0"),
      Token: body.token,
      CxId: body.cxId,
      TxId: body.txId,
      ReqTxId: body.reqTxId
    })
  };
  return {
    Auth: auth,
    UserGroupFlag: group,
    IndividualFlag: individual,
    ...plainFields(extraPlain),
    ...(await encryptFields(extraEnc, aesKey)),
    // 빈 문자열이라도 반드시 실려야 하는 필드(생략 시 7701001)
    ...explicitFields(extraExplicit)
  };
}

/** 고용·산재토탈 인증 승인 여부 (20P) */
async function comwelLoginCheck(apiKey, body) {
  return callTilko(apiKey, "/api/v2.0/KcomwelSimpleAuth/LoginCheck", (aesKey) => comwelPayload(aesKey, body));
}

/**
 * 고용·산재토탈 데이터 호출 (path + 최상위 조건 필드: 평문/암호문/빈 문자열 명시 분리)
 * extraExplicit 은 값을 비우더라도 키를 반드시 보낸다 — SelectGeunrojaGyIryeok 의 `GwanriNo`,
 * SelectBosuJeopsuList 의 `GwanriNo` 가 여기에 해당한다(생략 시 7701001).
 */
async function comwelDataCall(apiKey, body, path, extraPlain = {}, extraEnc = {}, extraExplicit = {}) {
  return callTilko(apiKey, path, (aesKey) => comwelPayload(aesKey, body, extraPlain, extraEnc, extraExplicit));
}

/** 토큰 자체가 검증되지 않은 응답(만료·재사용·위조) — 승인 대기와 구분해 재요청을 안내한다. */
function isTokenExpired(res) {
  if (!res) return false;
  const code = String(res.TargetCode || "");
  const msg = String(res.TargetMessage || res.Message || "");
  return /OACX_TOKEN_ERROR/i.test(code) || /토큰 검증 실패/.test(msg);
}

/**
 * 승인 전 응답(토큰 검증 실패·미인증)의 문구 패턴.
 * Result === false 하나만으로 '대기'로 묶으면, 근로복지공단이 사유와 함께 거절한 응답
 * (사업장 미가입·대표자 불일치 등)까지 전부 "아직 승인이 확인되지 않았습니다"로 가려진다.
 *
 * ⚠ 2026-12-10 보강: 간편인증 앱에서 승인하기 전에는 틸코/근로복지공단이
 * "토큰 검증 실패"·"인증이 완료되지 않았습니다"·"인증 진행 중"·"응답 없음" 같은
 * 미승인 문구를 돌려준다. 이 문구를 놓치면 첫 폴링(12초)에서 곧바로 "인증이 안 됐다"로
 * 멈춰 버리므로(사용자 12:13 실테스트 증상), 미승인 계열 표현을 넓게 담는다.
 * 명백한 거절/만료는 AUTH_REJECT_RE 에서 먼저 걸러 '대기'로 묶지 않는다.
 */
const AUTH_PENDING_RE = /토큰 검증 실패|토큰이 유효하지|인증이 완료되지|인증을 완료하지|인증 미완료|미승인|승인이 확인되지|승인 대기|인증 대기|인증 진행|진행 중|인증을 진행할 수 없습니다|로그인 요청이 실패|서명 대기|서명을 기다|응답이 없|응답을 기다|요청을 기다|아직 인증/;

/** 명백한 거절·점검 문구 — 이 경우에는 '대기'가 아니라 사유를 보여 주고 폴링을 멈춘다. */
const AUTH_REJECT_RE = /유효\s*시간.*(만료|지났|초과)|만료되었|사업장(이|은)?\s*(존재하지|없)|등록된 사업장이 없|가입되어 있지 않|가입되지 않|등록되어 있지 않|일치하지 않|명의가 다릅|야간\s*(점검|서|작업)|서비스\s*점검|점검\s*(중|시간)|이용이\s*제한|사용이\s*제한|요청이\s*취소|인증이\s*취소|승인이\s*거절|거절되었|처리할 수 없습니다/;

/** 간편인증 요청 후 이 시간 안의 토큰 오류는 "아직 승인 전"으로 본다(사용자가 앱에서 승인하는 시간). */
const COMWEL_TOKEN_GRACE_MS = 180000; // 3분
function isAuthPending(res) {
  const msg = String((res && (res.Message || res.TargetMessage)) || "");
  return AUTH_PENDING_RE.test(msg);
}

/**
 * 틸코가 사유를 주지 않고 실패하는 응답인지.
 *  - 미승인 세션에서 logincheck 계열이 HTTP 500 "An error has occurred." 만 돌려주는 경우가 있다.
 *  - 이때는 "승인 전"과 "진짜 오류"를 구분할 수 없으므로 확인 불가(대기)로 다룬다.
 */
function isGenericTilkoError(res) {
  if (!res || res.Status === "OK") return false;
  const msg = String(res.TargetMessage || res.Message || "").trim();
  if (/^an error has occurred\.?$/i.test(msg)) return true;
  if (/^HTTP 5\d\d$/i.test(msg)) return true;
  if (!msg) return true;
  return false;
}

/** 틸코 내부 정보·API키·포인트 문구 마스킹 */
function redactTilkoInternal(msg) {
  if (!msg) return null;
  return String(msg)
    .replace(/([A-Za-z0-9_-]*API[-_ ]?KEY[^0-9A-Za-z]*)[0-9A-Za-z_-]{8,}/gi, "$1***")
    .replace(/\b[0-9a-f]{24,}\b/gi, "***");
}

/** 고객 화면에 내보내도 되는 안전한 메시지인지 검증하고, 내부 오류/키 노출은 fallback으로 치환 */
function safeCustomerMessage(msg, fallback = "일시적으로 조회를 진행할 수 없습니다. 잠시 후 다시 시도해 주세요.") {
  const t = cleanMessage(msg);
  if (!t) return fallback;
  if (/(API[-_ ]?KEY|틸코|tilko|포인트|잔여|Token|CxId|TxId|ReqTxId|ErrorLog|Exception|Object reference|개체 참조|An error has occurred|HTTP 5\d\d|\b[0-9a-f]{16,}\b)/i.test(t)) {
    return fallback;
  }
  return /[가-힣]/.test(t) ? t : fallback;
}

/** 틸코 응답 다이내믹 진단값 (고객 화면에는 내보내지 않는다) */
function tilkoDiag(res) {
  if (!res) return null;
  return {
    status: res.Status || null,
    errorCode: res.ErrorCode ?? null,
    message: redactTilkoInternal(cleanMessage(res.TargetMessage || res.Message)) || null,
    targetCode: res.TargetCode || null,
    errorLog: redactTilkoInternal(cleanMessage(res.ErrorLog)) || null,
    http: res._http ?? null
  };
}

/**
 * 틸코 오류 응답을 화면 문구로 (내부 키·원문 차단) */
function tilkoErr(res) {
  if (!res) return null;
  if (res.Status === "OK") return cleanMessage(res.TargetMessage || res.Message) || null;
  return safeCustomerMessage(res.TargetMessage || res.Message, "자료를 자동으로 불러오지 못했습니다. 담당 세무사가 직접 확인합니다.");
}

/**
 * 데이터 API 실패를 고객에게 보여 줄 수 있는 한글 안내로 바꾼다.
 *  1) 틸코/근로복지공단이 한글 사유를 주면 그 사유를 그대로
 *  2) 아니면 오류 코드별 안내문
 *  3) 그래도 없으면 null (화면은 기본 문구를 쓴다)
 */
function comwelFailReason(res) {
  if (!res) return null;
  const reason = customerReason(res);
  if (reason) return reason;
  const code = Number(res.ErrorCode);
  const map = {
    7701001: "근로복지공단 조회 중 일시 오류가 발생했습니다(오류 코드 7701001).",
    7701002: "조회에 필요한 값이 빠져 근로복지공단 조회를 하지 못했습니다(오류 코드 7701002).",
    8801009: "간편인증 세션이 유효하지 않아 근로복지공단 조회를 하지 못했습니다(오류 코드 8801009).",
    8801026: "조회 요청 형식이 맞지 않아 근로복지공단 조회를 하지 못했습니다(오류 코드 8801026).",
    8801027: "조회 요청 형식이 맞지 않아 근로복지공단 조회를 하지 못했습니다(오류 코드 8801027)."
  };
  if (code && map[code]) return map[code];
  if (res._http === 500) return "근로복지공단 조회 서버가 요청을 처리하지 못했습니다(오류 코드 500).";
  return null;
}

/** 실패한 데이터 호출의 오류 코드를 한 곳에 모아 내려준다(고객 화면에는 쓰지 않는다). */
function comwelFailureCodes(worker, payroll) {
  const pick = (r) =>
    r
      ? {
          errorCode: r.ErrorCode ?? null,
          targetCode: r.TargetCode || null,
          status: r.Status || null,
          http: r._http ?? null
        }
      : null;
  return { workers: pick(worker), payroll: pick(payroll) };
}

/** 홈택스 응답의 실제 사유를 한 줄로 — 오류 코드 + 한글 사유(내부 키·영문 문구 제외) */
function hometaxDetailText(res) {
  if (!res) return null;
  const parts = [];
  if (res.ErrorCode) parts.push("코드 " + res.ErrorCode);
  const ko = safeCustomerMessage(cleanMessage(res.TargetMessage || res.Message), "");
  if (ko) parts.push(ko.slice(0, 100));
  return parts.length ? parts.join(" · ") : null;
}

/** 진단 객체({status,errorCode,targetCode,message})를 화면에 보여 줄 한 줄로 — 코드는 영문이어도 남긴다 */
function diagDetailText(d) {
  if (!d) return null;
  const parts = [];
  if (d.errorCode) parts.push("코드 " + d.errorCode);
  const target = String(d.targetCode || "").trim();
  if (target) parts.push("구분 " + target.slice(0, 40));
  const ko = safeCustomerMessage(cleanMessage(d.message), "");
  if (ko) parts.push(ko.slice(0, 100));
  return parts.length ? parts.join(" · ") : null;
}

/**
 * 틸코가 내려준 '실제 사유'(한글)만 뽑는다. 대기 안내 문구·내부 문구·영문 코드는 null.
 * 예: "사업장이 존재하지 않습니다", "대표자 정보가 일치하지 않습니다"
 */
function customerReason(res) {
  const msg = cleanMessage(res && (res.TargetMessage || res.Message));
  if (!msg) return null;
  if (AUTH_PENDING_RE.test(msg)) return null;
  return safeCustomerMessage(msg, "") || null;
}

/** 일시적 장애 문구 — 사유로 보여 주되 폴링을 멈추지는 않는다(다음 확인에 풀리는 경우가 많다) */
const TRANSIENT_RE = /일시적|잠시 후|시간 ?초과|timeout|과부하|부하|다시 시도|시스템 관리자|개상 참조|개체 참조|일시적인 장애/;

/**
 * 고용·산재 응답의 실제 사유를 한 줄 안내로 — 코드 + 사유.
 * ⚠ 2026-12-10.14: 영문 코드만 내려오는 경우(예: OACX_TOKEN_ERROR)도 문자열에 남긴다.
 *   이전에는 "구분 XXX"만 들어가고 화면 필터(한글만)에 걸러져 detail 줄이 통째로 사라졌다.
 *   이제는 작업자가 코드를 눈으로 확인할 수 있도록 항상 "코드 8801009 · 구분 OACX_TOKEN_ERROR · 토큰 검증 실패" 꼴로 만든다.
 */
function comwelDetailText(res) {
  if (!res) return null;
  return diagDetailText({
    errorCode: res.ErrorCode ?? null,
    targetCode: res.TargetCode || null,
    message: res.TargetMessage || res.Message || null
  });
}

/**
 * LoginCheck 응답 판정 — 승인 / 만료 / 승인 대기 / 사유 있는 실패를 구분한다.
 *  - 승인 대기: 명확한 대기 문구 또는 요청 후 3분(COMWEL_TOKEN_GRACE_MS) 안의 토큰 오류.
 *  - 실패: 사유가 한글로 내려온 경우 · 거절·점검 문구 · 토큰 오류가 아닌 코드 → 사유를 전달하고 멈춘다.
 *  - 2026-12-10.13: 3분이 지났는데도 승인이 아니면 사유가 비어 있어도 pending 으로 덮지 않는다.
 *    (이전에는 21:25 실행에서 공단이 돌려준 코드·사유가 화면에서 보이지 않았다.)
 */
function comwelLoginVerdict(res, opts = {}) {
  const r = res || {};
  const detail = comwelDetailText(r);
  const approved = r.Status === "OK" && !(r.Result === false || r.Result === "false");
  if (approved) return { approved: true, expired: false, pending: false, reason: null, detail: null, tokenErr: false, elapsed: null };

  const msg = String(r.TargetMessage || r.Message || "");
  const tokenErr = isTokenExpired(r);
  const rejected = AUTH_REJECT_RE.test(msg);

  // 인증 요청 시각(authAt)을 알면 그 뒤 3분 안의 토큰 오류는 "승인 전"으로 본다.
  const authAt = Number(opts.authAt || 0);
  const elapsed = authAt > 0 ? Date.now() - authAt : null;
  const withinGrace = elapsed === null ? true : elapsed >= 0 && elapsed < COMWEL_TOKEN_GRACE_MS;
  const explicitExpired = /유효\s*시간.*(만료|지났|초과)|만료되었|expired/i.test(msg);

  // 1) 유효시간이 명시적으로 지났으면 → 재요청 안내(폴링 중지)
  if (explicitExpired) {
    return { approved: false, expired: true, pending: false, reason: null, detail, tokenErr, rejected, elapsed };
  }
  // 2) 한글 사유가 내려온 경우 → 그 사유를 보여 주고 멈춘다(미가입·대표자 불일치 등)
  //    단, 일시 장애 문구는 다음 확인에서 풀릴 수 있으므로 계속 기다린다.
  const reason = customerReason(r);
  if (reason && !TRANSIENT_RE.test(reason)) {
    return { approved: false, expired: false, pending: false, reason, detail, tokenErr, rejected, elapsed };
  }
  // 3) 거절·점검·취소 등 명확한 문구
  if (rejected) {
    return {
      approved: false, expired: false, pending: false,
      reason: safeCustomerMessage(cleanMessage(msg), "") || null,
      detail, tokenErr, rejected, elapsed
    };
  }
  // 4) 그 밖(토큰 검증 실패 · 사유 없는 500 · 모르는 코드/응답) → **계속 기다린다**.
  //    ⚠ 2026-12-10.14 정정: 이전(.10~.13)에는
  //      · TargetCode 가 OACX_TOKEN_ERROR 가 아니면 곧바로 '실패'로 멈추고
  //      · 3분이 지난 뒤의 토큰 오류를 '만료'로 처리해
  //    사용자가 막 승인한 순간에도 "인증 상태를 확인하지 못했습니다"로 끝났다(21:46 실패).
  //    승인 전 응답은 어떤 코드로 오더라도 '아직 승인 전'이다 — 판정을 보수적으로 둔다.
  const pending = true;
  return { approved: false, expired: false, pending, reason: null, detail, tokenErr, rejected, elapsed, slow: tokenErr && !withinGrace };
}

/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* 비공개 정밀 수집 화면(admin.html) 서빙                                  */
/*  · 같은 워커·같은 오리진에서 /admin 또는 admin.* 호스트로만 열린다.     */
/*  · 응답 헤더로 검색엔진 색인을 막는다(noindex, nofollow, noarchive).     */
/*  · 프레임·리퍼러도 닫아 외부에 주소가 새지 않게 한다.                    */
/* ------------------------------------------------------------------ */
async function serveAdminPage(request, env) {
  const assetUrl = new URL(request.url);
  assetUrl.pathname = "/admin.html";
  assetUrl.search = "";
  const res = await env.ASSETS.fetch(
    new Request(assetUrl.toString(), { method: request.method, headers: request.headers })
  );
  const headers = new Headers(res.headers);
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
  headers.set("Cache-Control", "no-cache, no-store, must-revalidate");
  headers.set("Pragma", "no-cache");
  headers.set("Expires", "0");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  return new Response(res.body, { status: res.status, headers });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return json({ ok: true });
    const url = new URL(request.url);

    /* ── 비공개 정밀 수집(admin) 경로 ─────────────────────────────────────
     *  · admin.check-tax.co.kr(서브도메인) 또는 /admin 하나의 파일(admin.html)만 서빙한다.
     *  · /api/admin/* 는 아래 기존 API 핸드러를 그대로 재사용한다(접두어만 벗긴다).
     *  · 검색엔진에는 절대 노출하지 않는다 — noindex·nofollow 헤더 + robots Disallow,
     *    그리고 영업용 화면(index.html) 어디에도 링크가 없다. */
    const isAdminHost = /^admin\./i.test(url.hostname);
    const isAdminApi = url.pathname.startsWith("/api/admin/");
    const p = isAdminApi ? "/api" + url.pathname.slice("/api/admin".length) : url.pathname;
    const isAdminPage = isAdminHost
      ? !p.startsWith("/api/")
      : p === "/admin" || p === "/admin/" || p === "/admin.html";
    if (isAdminPage && (request.method === "GET" || request.method === "HEAD")) {
      return serveAdminPage(request, env, p);
    }

    if (url.hostname === "check-tax.co.kr" && !p.startsWith("/api/") && (request.method === "GET" || request.method === "HEAD")) {
      return Response.redirect("https://www.check-tax.co.kr" + url.pathname + url.search, 301);
    }

    // 담당자 코드 게이트 — 틸코 포인트가 나가는 요청은 코드가 맞을 때만 통과한다.
    // 통과하면 매핑된 담당자명(박준원/이정재)을 응답에 함께 내려 시트 '추천코드'에 쓰게 한다.
    let staffName = "";
    if (request.method === "POST" && STAFF_GATED_PATHS.includes(p)) {
      const gate = await staffGate(request, env);
      if (!gate.ok) return gate.response;
      staffName = gate.staffName;
    }

    if (p === "/api/health") {
      return json({
        ok: true,
        tilko_configured: Boolean(env.TILKO_API_KEY),
        staff_code_configured: Object.keys(staffCodesMap(env)).length > 0,
        staff_code_count: Object.keys(staffCodesMap(env)).length,
        version: WORKER_VERSION,
        features: {
          flow: "v1.0(hometax)+v2.0(comwel)",
          shared_session: true,
          batch_concurrency: 3,
          diagnostics: true,
          skip_biz_list: true,
          auth_probe_fallback: true,
          biz_no_fallback: true,
          comwel_v2_spec: true,
          comwel_auth_scope: "identity-only",   // Auth=신원+토큰, 플래그·조건은 최상위
          comwel_auth_encrypted: "identity+businessno", // 암호화: IdentityNumber·UserName·UserCellphoneNumber·BusinessNumber
          comwel_bizno_encrypted: true,         // 2026-12-10: 평문 사업자번호 => 틸코 HTTP 500 (실측)
          comwel_gwanri_explicit: true,         // 2026-12-10.7: GwanriNo 빈 문자열도 항상 전송(생략 시 7701001)
          comwel_status_poll: true,
          comwel_pending_grace_ms: COMWEL_TOKEN_GRACE_MS,
          comwel_reason_detail: true,   // LoginCheck 실제 사유를 message/detail로 전달
          comwel_detail_codes: true,    // 2026-12-10.13: detail 에 코드(ErrorCode)·사유를 함께 전달
          comwel_error_codes: true,     // 데이터 API 실패 시 ErrorCode/TargetCode를 errorCodes로 전달
          comwel_poll_interval_ms: 8000,
          comwel_poll_first_ms: 6000,       // 폰 승인 직후 첫 확인(짧게) — 이후 8초 간격
          comwel_poll_max: 8,               // 2단계 승인확인 누적 상한(자동) — 프론트가 강제
          comwel_poll_manual_extra: 3,      // 수동 버튼 클릭 시에만 추가 허용
          comwel_check_retry: 2,            // 확인 중 미승인이면 재확인(같은 예산에서 차감)
          auto_chain: true,
          biz_status: true,
          hometax_auth_object: true,        // 2026-12-10.9: 사업장목록·logincheck·uternaat32 는 {Auth:{…}}
          hometax_logincheck: "v1.0 Auth객체(신원 암호화·토큰 평문)", // 2026-12-10.15: v1.0 토큰은 v1.0 확인만 읽는다
          hometax_status_probe: "v1.0 logincheck → uternaat32(100P, 승인 시 /check 재사용)", // 2026-12-10.15
          hometax_check_probe: "v1.0 사업장목록 → logincheck → uternaat32", // 2026-12-10.15: 수동 버튼을 막지 않는다
          comwel_verdict_conservative: true, // 2026-12-10.14: 사유·만료가 아니면 끝내 멈추지 않음
          hometax_cellphone_alias: "alias>number>both", // 2026-12-10.11: 사업장목록 휴대폰 필드 순차 확인
          carryover_tax: true,              // 2026-12-10.13: 신고도움 응답에서 이월세액 있음/없음/확인필요
          hometax_bizlist_empty_retry: true, // 2026-12-10.11: 사업장목록 OK+0행이면 필드 별칭 바꿔 1회 더
          hometax_dates_plain: true,        // StartDate/EndDate 평문 + 실패 시 암호문 대체 재시도
          hometax_date_range: "yearly-365", // 2026-12-10.11: 연도별(365일 이내·윤년 366일 차단)
          hometax_date_fallback: true,      // 기간이 거부되거나 0행이면 날짜 없이 1회(기본 조회창)
          hometax_no_date_api: ["utecrcb013", "utecrcb005", "uteetbda01"], // 기간·Year 를 받지 않는 4개(실으면 8801026)
          hometax_diag_line: true,          // 2026-12-10.11: 시트 비고에 API별 상태·행 수·키 한 줄
          staff_code_gate: STAFF_GATED_PATHS, // 2026-12-10.12: 담당자 코드가 필요한 엔드포인트 목록
          hometax_status_poll: true,         // 2026-12-10.15: /api/hometax/status — v1.0 로 승인만 확인
          hometax_auto_check: true,          // 2026-12-10.12: 승인 확인 시 프론트가 조회를 자동 시작
          comwel_resume_on_visible: true,    // 2026-12-10.12: 백그라운드 복귀 시 즉시 1회 확인
          workers_summary: true,            // 2026-12-10.11: 근로자 이름·근무기간(입사~퇴사) 요약
          hometax_vat_return: true,         // 부가세 신고서 공급가액(stasAmt) → 연도별 매출 근거
          hometax_amount_keys: ["TotaAmt", "ogntxSbtrPmtTxamt", "totaTrsAmt", "stasAmt"],
          comwel_payroll_years: YEARS_BACK, // 보수총액 신고내역 보험년도별 조회(빈 2년 연속이면 중단)
          comwel_employee_distinct: true,   // 5년 합산 중복 제거 + 대표자 본인 제외
          comwel_check_skip_logincheck: true, // 2026-12-10.16: /check 의 skipLoginCheck — LoginCheck 중복 호출 제거
          hometax_help_prefetch: "always", // 2026-12-10.17: /status 의 help 를 사업장목록 성공 여부와 무관하게 재사용(100P 절약)
          fetch_timeout_guard: true,     // 2026-12-10.17: 프론트 fetch 타임아웃 — 「조회 중」 화면이 영구 정지하지 않게
          napbu_identity_fallback: true, // 2026-12-10.18: 종소세 납부서가 사업자번호 0건이면 주민등록번호(13자리)로 1회 보완 조회
          comwel_exclude_daily: true,    // 2026-12-10.18: 일용·그밖의·기타근로자 등 분류명은 상시근로자 수에서 제외
          refund_bracket: true,          // 2026-12-10.20: 예상 환급액을 구간(100~300·300~500만 원 …)으로 표시
          refund_eligibility: ["환급 가능성 높음", "환급 가능 · 세무사 정밀 검토", "세무사 정밀 검토 대상"], // estimation.eligibilityLabel
          refund_bracket_edges: [100, 300, 500, 1000, 2000], // 만원 경계
          admin_page: "/admin",             // 2026-12-11.01: 비공개 정밀 수집 화면(noindex·nofollow)
          admin_host: "admin.check-tax.co.kr", // DNS 연결 시 같은 화면(현재는 /admin 으로 서빙)
          admin_staff_gate: true,             // 담당자 코드 확인(/api/staff/verify) 후에만 입력·조회
          hometax_detail_mode: "UTERNAAZ110/JongHabSoDeugSe/SinGo · 주민번호 13자리(AES) · 연도별 5년",
          hometax_detail_only: true // 영업용(detailMode 없음) 호출에는 종소세 신고서를 부르지 않는다
        }
      });
    }

    /* ---------------- 담당자 코드 확인 (틸코 호출 없음 · 비공개 화면 게이트) ---------------- */
    //  포인트가 나가지 않는 확인용 엔드포인트. admin 화면이 첫 관문으로 부른다.
    //  응답에는 담당자명만 담고 코드·비밀값은 돌려주지 않는다.
    if (p === "/api/staff/verify" && request.method === "POST") {
      const gate = await staffGate(request, env);
      if (!gate.ok) return gate.response;
      return json({ ok: true, staffName: gate.staffName });
    }

    /* ---------------- 홈택스 간편인증 요청 ---------------- */
    if (p === "/api/hometax/auth" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        // v1.0 계열이 정본 (v1.0 으로 발급한 세션만 v1.0 데이터 API 가 받아 준다)
        const result = await callTilko(
          env.TILKO_API_KEY,
          "/api/v1.0/hometaxsimpleauth/simpleauthrequest",
          async (aesKey) => ({
            PrivateAuthType: String(body.authType ?? "0"),
            ...(await encryptFields(
              { UserName: body.userName, BirthDate: digits(body.birthDate), UserCellphoneNumber: digits(body.phone) },
              aesKey
            ))
          })
        );
        const auth = normalizeAuth(result.ResultData || result.Result || null);
        const ok = result.Status === "OK" && Boolean(auth && auth.Token);
        return json({
          ok,
          staffName,
          status: result.Status,
          errorCode: result.ErrorCode,
          message: ok
            ? "간편인증 요청을 보냈습니다."
            : safeCustomerMessage(
                result.TargetMessage || result.Message,
                "간편인증 요청을 보내지 못했습니다. 잠시 후 다시 시도해 주세요."
              ),
          auth
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- 홈택스 승인 확인 전용 (폴링용 경량) ---------------- */
    // v1.0 계열만 쓴다. 인증 요청(/api/hometax/auth)이 v1.0 토큰을 발급하므로 확인도 v1.0 이어야 한다.
    //  (2026-12-10.14 는 확인만 v2.0 LoginCheck 로 바꿔 v1.0 토큰을 못 읽었고, 승인을 마쳐도
    //   자동 조회와 수동 버튼이 모두 "아직 인증이 완료되지 않았습니다"로 막혔다.)
    //  · 승인됨  → { authenticated: true, help }  (help 는 /check 가 넘겨받아 100P 를 아낀다)
    //  · 미승인  → { authenticated: false, pending: true }
    //  · 1) 완료여부 확인(v1.0 logincheck, 20P) — 미승인이면 HTTP 500 이라 과금이 없다.
    //  · 2) 그래도 확정되지 않으면 신고도움(uternaat32, 100P) 1회로 확인한다(승인 전에도 OK 가
    //       올 수 있어 응답 내용까지 본다 — helpApproved).
    if (p === "/api/hometax/status" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        const session = await createTilkoSession(env.TILKO_API_KEY);
        const checkRes = await hometaxLoginCheck(env.TILKO_API_KEY, body, session);
        const cls = classifyAuthRes(checkRes);
        const diagnostics = {
          status: checkRes?.Status || null,
          errorCode: checkRes?.ErrorCode ?? null,
          targetCode: checkRes?.TargetCode || null,
          http: checkRes?._http ?? null,
          message: cleanMessage(checkRes?.TargetMessage || checkRes?.Message) || null,
          attempts: checkRes?._attempts || null
        };
        if (cls === "ok") {
          return json({
            ok: true,
            authenticated: true,
            pending: false,
            via: "logincheck",
            staffName,
            message: "홈택스 간편인증이 확인되었습니다.",
            diagnostics
          });
        }
        // 2) 신고도움으로 확정 — 승인 뒤에는 이 응답을 /check 첫 배치에 그대로 재사용한다.
        const nowYear = new Date().getFullYear();
        const probe = await probeHometaxAuth(session, body, nowYear);
        const helpRes = probe.res || null;
        diagnostics.help = {
          status: helpRes?.Status || null,
          http: helpRes?._http ?? null,
          errorCode: helpRes?.ErrorCode ?? null,
          rows: rowsOf(helpRes).length
        };
        if (helpApproved(helpRes)) {
          return json({
            ok: true,
            authenticated: true,
            pending: false,
            via: "uternaat32",
            help: helpRes,
            staffName,
            message: "홈택스 간편인증이 확인되었습니다.",
            diagnostics
          });
        }
        return json({
          ok: true,
          authenticated: false,
          pending: true,
          staffName,
          status: helpRes?.Status || checkRes?.Status || null,
          errorCode: helpRes?.ErrorCode ?? checkRes?.ErrorCode ?? null,
          targetCode: checkRes?.TargetCode || null,
          detail: hometaxDetailText(checkRes) || hometaxDetailText(helpRes),
          message: "아직 홈택스 간편인증 승인이 확인되지 않았습니다.",
          diagnostics
        });
      } catch (err) {
        return json({ ok: false, authenticated: false, pending: true, message: err.message }, 500);
      }
    }

    /* ---------------- 홈택스 인증확인 + 자료수집 ---------------- */
    if (p === "/api/hometax/check" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();

        // 요청 전체에서 공개키/AES 키를 1회만 준비해 모든 호출이 재사용한다.
        const session = await createTilkoSession(env.TILKO_API_KEY);
        const wanted = digits(body.bizNo);
        // 비공개 정밀 수집 — /api/admin/* 또는 detailMode:true 일 때만 종소세 신고서 등 상세를 더한다.
        //  영업용(/api/hometax/check 기본)은 detailMode 가 없어 예전과 완전히 같게 동작한다.
        const detailMode = body.detailMode === true || isAdminApi;

        // 1) 사업장 목록 (v1.0, 200P) — 인증 확인을 겸한다. 다른 사업장 재조회는
        //    프론트가 들고 있는 bizMeta 로 대체해 200P 를 아낀다.
        let authState = "unknown";
        let authMessage = null;
        let bizSummary = { allBiz: [], bizCount: 0, rawCount: 0 };
        let bizStatus = null;
        let bizMessage = null;
        let bizHttp = null;
        let bizSource = "hometax";

        if (body.skipBizList && wanted && Array.isArray(body.bizMeta) && body.bizMeta.length) {
          bizSummary = {
            bizName: body.bizMeta[0].bizName || null,
            bizNo: body.bizMeta[0].bizNo || null,
            bizType: body.bizMeta[0].bizType || null,
            addr: body.bizMeta[0].addr || null,
            bizStatus: body.bizMeta[0].bizStatus || null,
            bizStatusCode: body.bizMeta[0].bizStatusCode || null,
            bizClosed: body.bizMeta[0].bizClosed ?? null,
            bizClosedDate: body.bizMeta[0].bizClosedDate || null,
            openDate: body.bizMeta[0].openDate || null,
            bizCount: body.bizMeta.length,
            rawCount: body.bizMeta.length,
            allBiz: body.bizMeta
          };
          bizStatus = "CACHED";
          bizSource = "cache";
          // 사업장목록을 이미 받아 왔다는 것은 그 순간 세션이 승인 상태였다는 뜻이다
          // (/api/hometax/status 의 deep 확인에서 목록을 받아 넘긴 경우).
          //  → 미승인 세션은 목록 호출이 HTTP 500 이므로 이 캐시는 승인 근거가 된다.
          authState = "ok";
        } else {
          const bizRes = await sendHometaxAuthFamily(session, body, "/api/v1.0/hometaxsimpleauth/mybusinessregistrations2", { wantRows: true });
          const cls = classifyAuthRes(bizRes);
          bizStatus = bizRes?.Status || null;
          bizHttp = bizRes?._http ?? null;
          bizMessage = cleanMessage(bizRes?.TargetMessage || bizRes?.Message);
          if (cls === "ok") {
            bizSummary = summarizeBiz(bizRes);
            authState = "ok";
            // 목록이 여전히 비었으면 다른 사업자 조회 엔드포인트(mybizinfo)를 한 번만 더 본다.
            // (필드 별칭도 다르고, 계정에 따라 돌려주는 목록이 다르다 — 0건보다는 낫다.)
            if (!(bizSummary.allBiz || []).length) {
              const alt = await sendHometaxAuthFamily(
                session,
                body,
                "/api/v1.0/hometaxsimpleauth/mybizinfo",
                { wantRows: true }
              );
              if (alt?.Status === "OK") {
                const altSummary = summarizeBiz(alt);
                if ((altSummary.allBiz || []).length) {
                  bizSummary = altSummary;
                  bizSource = "hometax(mybizinfo)";
                }
              }
            }
          } else if (cls === "pending") {
            authState = "pending";
            authMessage = bizMessage || authMessage;
          }
        }

        // 2) 사업장 목록으로 판정이 안 되면 완료여부 확인 (v1.0, 20P).
        //    미승인 세션이면 HTTP 500 만 오고 사유가 없으므로 "확인 불가"로 남긴다.
        let loginDiag = null;
        if (authState === "unknown") {
          const checkRes = await hometaxLoginCheck(env.TILKO_API_KEY, body, session);
          const cls = classifyAuthRes(checkRes);
          const msg = cleanMessage(checkRes.TargetMessage || checkRes.Message);
          loginDiag = {
            status: checkRes?.Status || null,
            errorCode: checkRes?.ErrorCode ?? null,
            targetCode: checkRes?.TargetCode || null,
            http: checkRes?._http ?? null,
            message: msg || null,
            attempts: checkRes?._attempts || null
          };
          if (cls === "ok") authState = "ok";
          else if (cls === "pending") {
            authState = "pending";
            authMessage = msg || authMessage;
          }
        }

        // 미승인으로 확정된 경우에만 데이터 호출을 하지 않는다.
        if (authState === "pending") {
          return json({
            ok: false,
            authenticated: false,
            pending: true,
            status: "Error",
            errorCode: loginDiag?.errorCode ?? null,
            targetCode: loginDiag?.targetCode ?? null,
            detail: loginDiag ? diagDetailText(loginDiag) : authMessage,
            message: "아직 인증이 완료되지 않았습니다. 스마트폰에서 승인한 뒤 다시 눌러 주세요.",
            diagnostics: loginDiag ? [loginDiag] : null
          });
        }

        // 3) 사업자번호는 요청값 → 홈택스 사업장 목록 순으로 고른다.
        const selected =
          (bizSummary.allBiz || []).find((b) => digits(b.bizNo) === wanted) ||
          (bizSummary.allBiz || []).find((b) => digits(b.bizNo)) ||
          null;
        const bizNo = wanted || (selected ? digits(selected.bizNo) : "");

        // 3-1) 홈택스 사업장 목록이 비었으면 "(등록된 사업장 없음)" 대신 사용자가 입력한
        //      사업자번호를 사업장으로 채운다. 화면·시트가 실제 조회 대상과 같아진다.
        if (!(bizSummary.allBiz || []).length) {
          const rawCount = Number(bizSummary.rawCount || 0);
          bizSummary = bizSummaryFromInput(wanted || bizNo, rawCount);
          bizSource = bizNo ? "input" : "none";
        } else {
          bizSource = bizSource === "cache" ? "cache" : "hometax";
        }
        let selectedBiz =
          selected ||
          (bizNo
            ? {
                bizNo,
                bizName: null,
                bizType: null,
                addr: null,
                bizStatus: bizSummary.bizStatus || null,
                bizStatusCode: bizSummary.bizStatusCode || null,
                bizStatusDetail: bizSummary.bizStatusDetail || null,
                bizClosed: bizSummary.bizClosed ?? null,
                bizClosedDate: bizSummary.bizClosedDate || null,
                openDate: bizSummary.openDate || null,
                bizStatusNote: bizSummary.bizStatusNote || null
              }
            : null);

        // 4) 인증 여부가 아직 확정되지 않았으면(logincheck·사업장목록이 500/오류) 사업자번호가
        //    필요 없는 첫 호출(신고도움, 100P)로 확인하고 그 결과를 첫 배치에 재사용한다.
        //    (2026-12-10.13 에서 이 경로로 1단계 조회가 정상 완료됐다 — 21:45 시트 기록 참조)
        //    /api/hometax/status 가 이미 확인해 넘겨준 응답(body.helpRes)이 있으면 다시 부르지 않는다.
        let prefetched = {};
        const nowYear = new Date().getFullYear();
        // /api/hometax/status 가 uternaat32 로 승인을 확인하며 받아 온 신고도움 응답(body.helpRes)이
        // 있으면 그대로 쓴다 — 사업장목록으로 인증이 이미 확인된 경우(authState === "ok")에도
        // 재사용해야 100P 를 두 번 내지 않는다. (이전에는 authState 가 ok 면 이 분기를 통째로
        // 건너뛰어, 승인 확인에서 받아 온 도움 응답을 버리고 신고도움을 다시 조회했다.)
        if (body.helpRes && body.helpRes.Status === "OK") {
          prefetched = { help: { res: body.helpRes, job: hometaxHelpJob(nowYear) } };
          if (authState !== "ok") authState = "ok";
        } else if (authState !== "ok") {
          const probe = await probeHometaxAuth(session, body, nowYear);
          if (probe.res?.Status !== "OK") {
            return json({
              ok: false,
              authenticated: false,
              pending: true,
              status: probe.res?.Status || null,
              errorCode: probe.res?.ErrorCode ?? null,
              targetCode: probe.res?.TargetCode || null,
              detail: hometaxDetailText(probe.res) || (loginDiag ? diagDetailText(loginDiag) : null),
              message: "아직 인증이 완료되지 않았습니다. 스마트폰에서 승인한 뒤 다시 눌러 주세요.",
              diagnostics: [{
                label: probe.job.label,
                path: probe.job.path,
                status: probe.res?.Status || null,
                errorCode: probe.res?.ErrorCode ?? null,
                message: cleanMessage(probe.res?.TargetMessage || probe.res?.Message),
                http: probe.res?._http ?? null
              }]
            });
          }
          prefetched = { help: probe };
          authState = "ok";
        }

        if (!bizNo) {
          return json({
            ok: false,
            authenticated: true,
            staffName,
            message: "홈택스 사업장 목록을 자동으로 가져오지 못했습니다. 사업자등록번호를 직접 입력하고 다시 조회해 주세요."
          });
        }

        const collected = await collectHometax(session, body, bizNo, {
          prefetched,
          detailMode,
          bizSummary,
          bizSource,
          bizStatus
        });

        // 사업장 목록이 비었으면 신고도움(홈택스 세션)의 사업자 정보로 상호·상태·폐업일을 채운다.
        if (!(bizSummary.allBiz || []).length && collected.help) {
          const h = collected.help;
          if (!bizSummary.bizName && h.bizName) bizSummary.bizName = h.bizName;
          if (!bizSummary.bizNo && h.bizNo) bizSummary.bizNo = digits(h.bizNo) || h.bizNo;
          if (!bizSummary.addr && h.addr) bizSummary.addr = h.addr;
          if (h.bizName || h.bizNo) {
            bizSummary.bizStatusNote = h.closedDate
              ? "홈택스 사업장목록 응답 없음 · 신고도움 세션 기준 폐업(" + h.closedDate + ")"
              : "홈택스 사업장목록 응답 없음 · 신고도움 세션으로 상호 확인(상태 미확인)";
            bizSummary.source = "session";
          }
          if (h.closedDate) {
            bizSummary.bizClosed = true;
            bizSummary.bizClosedDate = h.closedDate;
            bizSummary.bizStatus = "폐업";
          } else if (!bizSummary.bizStatus && h.bizStatusCd) {
            // 홈택스 사업자상태코드: 01 계속사업자 · 02 휴업자 · 03 폐업자
            const codeMap = { "01": "계속사업자", "02": "휴업자", "03": "폐업자" };
            const mapped = codeMap[String(h.bizStatusCd).trim()];
            if (mapped) {
              bizSummary.bizStatus = mapped;
              bizSummary.bizStatusCode = String(h.bizStatusCd).trim();
              bizSummary.bizStatusDetail = "uternaat32 SessionMap bmanStatCd=" + String(h.bizStatusCd).trim();
              if (mapped === "폐업자") bizSummary.bizClosed = true;
            }
          }
          if (selectedBiz) {
            selectedBiz.bizName = selectedBiz.bizName || bizSummary.bizName;
            selectedBiz.bizClosed = selectedBiz.bizClosed ?? bizSummary.bizClosed;
            selectedBiz.bizClosedDate = selectedBiz.bizClosedDate || bizSummary.bizClosedDate;
            selectedBiz.bizStatus = selectedBiz.bizStatus || bizSummary.bizStatus;
            selectedBiz.bizStatusNote = bizSummary.bizStatusNote;
          } else if (bizNo) {
            selectedBiz = { bizNo, ...bizSummary };
          }
        }

        const employeesInput = Number(body.employees || 0);
        const youthInput = Number(body.youthEmployees || 0);
        const estimation = estimateRefund({
          years: collected.years || [],
          taxPaidTotal: collected.taxPaidTotal || 0,
          employees: employeesInput || null,
          youthEmployees: youthInput || null,
          metro: body.metro !== false,
          cashSales: collected.cash?.sales || 0
        });

        return json({
          ok: true,
          authenticated: true,
          staffName,
          bizSummary,
          bizSource,
          bizStatus,
          bizMessage,
          bizList: { status: bizStatus, message: bizMessage, http: bizHttp, rows: bizSummary.rawCount || 0, source: bizSource },
          selectedBiz,
          data: collected,
          detail: collected.detail || null,
          detailMode: Boolean(detailMode),
          carryoverTax: collected.carryoverTax || null,
          estimation
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- 예상 환급액 재산출 (추가 조회 비용 없음) ---------------- */
    if (p === "/api/estimate" && request.method === "POST") {
      try {
        const body = await request.json();
        const estimation = estimateRefund({
          years: body.years || [],
          taxPaidTotal: Number(body.taxPaidTotal || 0),
          employees: Number(body.employees || 0) || null,
          youthEmployees: Number(body.youthEmployees || 0) || null,
          metro: body.metro !== false,
          cashSales: Number(body.cashSales || 0)
        });
        return json({ ok: true, estimation });
      } catch (err) {
        return json({ ok: false, message: err.message }, 400);
      }
    }

    /* ---------------- 고용·산재토탈서비스 (2단계) ---------------- */
    if (p === "/api/comwel/auth" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        const jumin = identityNumberOf(body) || digits(body.jumin);
        if (!body.userName || jumin.length !== 13 || !digits(body.phone)) {
          return json({
            ok: false,
            code: "MISSING_CREDENTIAL",
            message: "고용·산재토탈 간편인증에는 성함·주민등록번호 13자리·휴대폰번호가 모두 필요합니다."
          }, 400);
        }
        // v2.0 SimpleAuthRequest 는 평면 필드가 정본이다(IdentityNumber 필수).
        const result = await callTilko(env.TILKO_API_KEY, "/api/v2.0/KcomwelSimpleAuth/SimpleAuthRequest", async (aesKey) => ({
          PrivateAuthType: String(body.authType ?? "0"),
          ...(await encryptFields(
            {
              IdentityNumber: jumin,
              UserName: body.userName,
              UserCellphoneNumber: digits(body.phone)
            },
            aesKey
          ))
        }));
        const rawAuth = result.ResultData || result.Result || null;
        const auth = normalizeAuth(rawAuth) || (rawAuth && typeof rawAuth === "object" && rawAuth.Token ? { Token: rawAuth.Token, CxId: rawAuth.CxId, TxId: rawAuth.TxId, ReqTxId: rawAuth.ReqTxId } : null);
        const ok = result.Status === "OK" && Boolean(auth && auth.Token);
        return json({
          ok,
          staffName,
          status: result.Status,
          errorCode: result.ErrorCode,
          message: ok
            ? "고용·산재토탈 간편인증 요청을 보냈습니다."
            : safeCustomerMessage(
                result.TargetMessage || result.Message,
                "고용·산재토탈 인증을 진행하지 못했습니다. 담당 세무사가 직접 확인합니다."
              ),
          // 프론트는 이 값을 그대로 comwelSession 에 합쳐 /check · /status 로 넘긴다.
          auth: auth
            ? {
                token: auth.Token,
                cxId: auth.CxId,
                txId: auth.TxId,
                reqTxId: auth.ReqTxId,
                Token: auth.Token,
                CxId: auth.CxId,
                TxId: auth.TxId,
                ReqTxId: auth.ReqTxId
              }
            : null
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- 고용·산재토탈 승인 확인 (20P, 폴링용) ---------------- */
    if (p === "/api/comwel/status" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        const res = await comwelLoginCheck(env.TILKO_API_KEY, body);
        const { approved, expired, pending, reason, tokenErr, elapsed, detail } = comwelLoginVerdict(res, { authAt: body.authAt });
        return json({
          ok: true,
          authenticated: Boolean(approved),
          pending,
          expired,
          retry: expired,
          status: res.Status || null,
          errorCode: res.ErrorCode ?? null,
          targetCode: res.TargetCode || null,
          elapsedMs: elapsed,
          message: approved
            ? "고용·산재토탈 인증이 확인되었습니다."
            : expired
            ? "간편인증 유효시간이 지났습니다. 고용·산재토탈 간편인증을 다시 요청해 주세요."
            : pending
            ? "아직 고용·산재토탈 인증 승인이 확인되지 않았습니다."
            : reason || "고용·산재토탈 인증 상태를 확인하지 못했습니다. 담당 세무사가 직접 확인합니다.",
          // 화면의 작은 안내 줄에 틸코·공단이 돌려준 실제 코드·사유를 그대로 보여 준다.
          detail: approved ? null : detail,
          diagnostics: tilkoDiag(res)
        });
      } catch (err) {
        return json({ ok: false, authenticated: false, message: err.message }, 500);
      }
    }

    if (p === "/api/comwel/check" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        const bizNo = digits(body.bizNo);
        if (!bizNo) {
          return json({
            ok: false,
            authenticated: false,
            staffName,
            code: "MISSING_BUSINESS_NUMBER",
            message: "사업자등록번호를 확인할 수 없어 고용·산재토탈 조회를 진행하지 않았습니다."
          }, 400);
        }

        // 로그인 대상 사업장의 주체 구분 (사업장=1, 대표자=1)
        const { group, individual } = comwelFlags(body);
        // Auth 객체에는 신원·토큰만. 최상위에서
        //   암호화: BusinessNumber (평문이면 틸코가 HTTP 500으로 끊는다 — 2026-12-10 실측)
        //   평문  : UserGroupFlag·IndividualFlag·BoheomFg·GyStatusCd·BoheomYear·GwanriNo·GeunrojaNm
        //   ⚠ GwanriNo 는 **빈 값이어도 반드시** 보낸다(생략하면 7701001 널 참조). 암호화하지 않는다.
        //     · GwanriNo "" + GeunrojaNm ""  → 8801009/OACX_TOKEN_ERROR (규격 통과, 16:23 프로브)
        //     · GwanriNo 생략               → 7701001 (개체 참조 오류)
        //   ⚠ GeunrojaRgNo(주민번호)는 보내지 않는다 — 빈 문자열도 암호화 필드라 9910017 복호화 오류.
        const commonPlain = { BoheomFg: "2", GyStatusCd: "3" }; // 산재+고용 전체 / 고용+종료+휴직 전체
        const commonEnc = { BusinessNumber: bizNo }; // 사업자번호(암호화)
        const gwanriNo = body.gwanriNo ? String(body.gwanriNo) : "";
        const geuExplicit = { GwanriNo: gwanriNo, GeunrojaNm: "" };
        const bosuExplicit = { GwanriNo: gwanriNo };

        // 1) 승인 확인 (20P) — 승인 전에 데이터를 호출하면 100P×2를 버리게 된다.
        //    ⚠ 2026-12-10.16 긴급 수정: 프론트가 /api/comwel/status 로 방금 승인(authenticated:true)을
        //    확인하고 이어서 부르는 경우(skipLoginCheck:true)에는 LoginCheck 를 **다시 부르지 않는다**.
        //    실측(22:29:22 승인 통과 → 22:29:24 /check): 승인 2초 뒤의 두 번째 LoginCheck 가 같은 토큰을
        //    pending 으로 돌려주며 데이터 조회를 통째로 막고 20P 를 더 썼다.
        //    수동 버튼처럼 프론트가 이 엔드포인트를 직접 부를 때(skipLoginCheck 없음)만 승인 확인을 한다.
        const skipLoginCheck = body.skipLoginCheck === true;
        if (!skipLoginCheck) {
          const login = await comwelLoginCheck(env.TILKO_API_KEY, body);
          const verdict = comwelLoginVerdict(login, { authAt: body.authAt });
          if (!verdict.approved) {
            return json({
              ok: false,
              authenticated: false,
              pending: verdict.pending,
              expired: verdict.expired,
              retry: verdict.expired,
              status: login.Status || null,
              errorCode: login.ErrorCode ?? null,
              elapsedMs: verdict.elapsed,
              message: verdict.expired
                ? "간편인증 유효시간이 지났습니다. 고용·산재토탈 간편인증을 다시 요청한 뒤 승인해 주세요."
                : verdict.pending
                ? "아직 고용·산재토탈 인증 승인이 확인되지 않았습니다. 스마트폰에서 승인한 뒤 다시 시도해 주세요."
                : verdict.reason || "고용·산재토탈 인증을 확인하지 못했습니다. 잠시 후 다시 시도해 주세요.",
              detail: verdict.expired ? null : (verdict.reason || verdict.detail),
              diagnostics: tilkoDiag(login)
            });
          }
        }

        // 2) 근로자 고용정보 현황 (100P)
        const worker = await comwelDataCall(
          env.TILKO_API_KEY,
          body,
          "/api/v2.0/KcomwelSimpleAuth/SelectGeunrojaGyIryeok",
          commonPlain,
          commonEnc,
          geuExplicit
        );
        const workerRows = findArray(worker) || [];

        // 3) 보수총액 신고내역 (100P/년) — BoheomYear(YYYY)는 한 해만 받으므로 5개년을 연도별로 조회한다.
        //    빈 응답이 2년 연속이면 그 앞은 더 볼 필요가 없다고 보고 중단한다(포인트 보호).
        const boheomYear = digits(body.boheomYear) || String(new Date().getFullYear() - 1);
        const nowY = new Date().getFullYear();
        const payrollYears = [];
        let payroll = null;
        let emptyStreak = 0;
        const yearsToTry = [];
        for (let y = nowY - 1; y >= nowY - YEARS_BACK; y--) yearsToTry.push(String(y));
        for (const y of yearsToTry) {
          const r = await comwelDataCall(
            env.TILKO_API_KEY,
            body,
            "/api/v2.0/KcomwelSimpleAuth/SelectBosuJeopsuList",
            { BoheomYear: y },
            commonEnc,
            bosuExplicit
          );
          const rows = findArray(r) || [];
          payrollYears.push({
            year: Number(y),
            rows,
            count: rows.length,
            total: sumByKey(rows, ["GYB_NYEONGGAN_BOSU_CHONGAK", "SJB_NYEONGGAN_BOSU_CHONGAK", "GY_BOSU_CHONGAK_M1_3", "SJB_BOSU_CHONGAK"]).total,
            status: r.Status || null,
            errorCode: r.ErrorCode ?? null,
            message: tilkoErr(r)
          });
          if (!payroll) payroll = r;
          else if (r.Status === "OK" && payroll.Status !== "OK") payroll = r;
          if (isAuthPending(r)) break; // 토큰 만료·미승인이면 더 호출하지 않는다
          if (rows.length === 0) {
            emptyStreak += 1;
            if (emptyStreak >= 2) break;
          } else {
            emptyStreak = 0;
          }
          await sleep(200);
        }
        // 화면·응답 호환용: 가장 최근 연도 결과
        const payrollRows = payrollYears.length ? payrollYears[0].rows : [];
        const boheomYearLatest = payrollYears.length ? String(payrollYears[0].year) : boheomYear;

        // 근로자 수: 근로자고용정보 + 5년 보수총액 명세의 성명을 합해 중복 제거(대표자 본인 제외)
        const employeeCount = countDistinctEmployees(
          [workerRows, ...payrollYears.map((p) => p.rows)],
          body.userName
        );
        // 근로자 이름 + 근무기간(입사·퇴사) — 시트 '근로자인원'란이 함께 쓴다(주민번호 제외).
        const employeeSummary = buildWorkerSummary(
          [workerRows, ...payrollYears.map((p) => p.rows)],
          body.userName
        );
        // “일용근로자·그밖의근로자·기타근로자” 같은 분류명은 사람 수에서 뺀다(세액공제 과장 방지).
        //  몇 가지 명칭을 뺐는지는 참고용으로만 내려 보낸다(고객 화면에는 “제외 n건”으로 표시).
        const excludedEmployeeCount = countExcludedEmployeeNames(
          [workerRows, ...payrollYears.map((p) => p.rows)]
        );

        if (isAuthPending(worker) || isAuthPending(payroll)) {
          if (skipLoginCheck) {
            // 승인 확인은 /api/comwel/status 에서 이미 끝났다. 여기서 재조회(100P×2)를 반복하지 않고
            // 토큰/미인증 오류를 그대로 전달해 "인증은 완료·조회 지연" 안내로 넘긴다(추가 과금 없음).
            return json({
              ok: false,
              authenticated: true,
              pending: false,
              code: "COMWEL_DATA_AUTH_PENDING",
              message: "고용·산재토탈 인증은 완료됐지만 근로자 내역 조회가 지연되고 있습니다. 담당 세무사가 직접 확인합니다.",
              detail: comwelFailReason(worker) || comwelFailReason(payroll),
              errorCodes: comwelFailureCodes(worker, payroll),
              loginCheckSkipped: true,
              diagnostics: {
                workers: tilkoDiag(worker),
                payroll: tilkoDiag(payroll),
                request: { bizNo, skipLoginCheck, gwanriNoPlain: gwanriNo }
              }
            });
          }
          return json({
            ok: false,
            authenticated: false,
            pending: true,
            message: "아직 고용·산재토탈 인증이 완료되지 않았습니다. 스마트폰에서 승인한 뒤 다시 확인해 주세요.",
            detail: null,
            diagnostics: { workers: tilkoDiag(worker), payroll: tilkoDiag(payroll) }
          });
        }

        const gotData =
          worker.Status === "OK" ||
          payroll.Status === "OK" ||
          workerRows.length > 0 ||
          payrollRows.length > 0;

        if (!gotData) {
          // 사유·오류코드를 고객 화면 문구로 빠짐없이 전달한다(내부 키·영문 원문은 제외).
          const failReason = comwelFailReason(worker) || comwelFailReason(payroll);
          return json({
            ok: false,
            authenticated: true,
            message: "고용·산재토탈 근로자 내역을 자동으로 불러오지 못했습니다. 담당 세무사가 직접 확인합니다.",
            detail: failReason,
            errorCodes: comwelFailureCodes(worker, payroll),
            workers: { errorCode: worker.ErrorCode || null, targetCode: worker.TargetCode || null, message: tilkoErr(worker) },
            payroll: { errorCode: payroll.ErrorCode || null, targetCode: payroll.TargetCode || null, message: tilkoErr(payroll) },
            diagnostics: {
              workers: tilkoDiag(worker),
              payroll: tilkoDiag(payroll),
              // 다음 런에서 원인을 바로 볼 수 있도록 실제 전송한 규격을 남긴다.
              request: {
                userGroupFlag: group,
                individualFlag: individual,
                boheomYear,
                bizNo,
                boheomFg: commonPlain.BoheomFg,
                gyStatusCd: commonPlain.GyStatusCd,
                businessNumberEncrypted: true,
                gwanriNoSent: true,
                gwanriNoPlain: gwanriNo,
              }
            }
          });
        }

        return json({
          ok: true,
          authenticated: true,
          staffName,
          employeeCount,
          excludedEmployeeCount,
          employeeSummary,
          loginCheckSkipped: skipLoginCheck,
          workers: {
            rows: workerRows.slice(0, 300),
            count: workerRows.length,
            employeeCount,
            excludedCount: excludedEmployeeCount,
            summary: employeeSummary,
            summaryText: workerSummaryText(employeeSummary),
            status: worker.Status || null,
            errorCode: worker.ErrorCode || null,
            message: tilkoErr(worker)
          },
          payroll: {
            rows: payrollRows.slice(0, 300),
            count: payrollRows.length,
            total: payrollYears.length ? payrollYears[0].total : 0,
            boheomYear: boheomYearLatest,
            status: payroll.Status || null,
            errorCode: payroll.ErrorCode || null,
            message: tilkoErr(payroll),
            // 5년 보수총액 신고내역 (연도별)
            years: payrollYears.map((p) => ({
              year: p.year,
              count: p.count,
              total: p.total,
              status: p.status,
              errorCode: p.errorCode,
              message: p.message
            }))
          }
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- static assets (HTML 은 캐시 금지) ---------------- */
    // 경정청구 전용 사이트: 메인(/)이 곧 경정청구 조회 페이지다.
    // /refund · /refund.html 로 들어와도 같은 HTML(index.html)을 그대로 렌더한다.
    let assetRequest = request;
    if ((request.method === "GET" || request.method === "HEAD") && (p === "/refund" || p === "/refund.html" || p === "/refund/")) {
      const assetUrl = new URL(request.url);
      assetUrl.pathname = "/index.html";
      assetRequest = new Request(assetUrl.toString(), { method: request.method, headers: request.headers });
    }
    const res = await env.ASSETS.fetch(assetRequest);
    const ctype = res.headers.get("content-type") || "";
    if (ctype.includes("text/html") || p.endsWith(".html") || p === "/" || p === "") {
      const headers = new Headers(res.headers);
      headers.set("Cache-Control", "no-cache, no-store, must-revalidate");
      headers.set("Pragma", "no-cache");
      headers.set("Expires", "0");
      return new Response(res.body, { status: res.status, headers });
    }
    return res;
  }
};
