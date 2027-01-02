-- البيانات المرجعية للمنصة. آمنة التكرار: تضيف ما غاب، ولا تغيّر قيمة ضبطها المالك.
insert into core.currencies(code, name, symbol, minor_digits, sort) values
 ('YER-A','ريال عدن','ر.ي عدن',2,1), ('YER-S','ريال صنعاء','ر.ي صنعاء',2,2), ('SAR','ريال سعودي','ر.س',2,3), ('USD','دولار أمريكي','$',2,4) on conflict do nothing;
insert into sync.catalog_state(id) values (1) on conflict do nothing;

insert into core.account_kinds(code, label, parent_kinds, is_network, is_seller, max_devices, sort) values
 ('customer','عميل','{}',false,false,2,1), ('distributor','موزع رئيسي','{}',true,true,3,2), ('agent','وكيل','{distributor}',true,true,3,3),
 ('subagent','وكيل فرعي','{agent}',true,true,3,4), ('pos','نقطة بيع','{agent}',false,true,3,5), ('merchant','تاجر','{}',false,false,3,6) on conflict do nothing;

insert into core.abilities(code, label) values
 ('BUY','شراء الخدمات'), ('SELL_CASH','بيع نقدي لزبون'), ('SELL_SIM','بيع شرائح الاتصال'), ('RESERVE_SIM','حجز رقم شريحة'), ('CASH_TOPUP','تغذية عميل أو تابع نقداً'),
 ('TRF_CUSTOMER','تحويل إلى عميل'), ('TRF_AGENT','تحويل إلى وكيل'), ('TRF_NETWORK','تحويل داخل شبكته'), ('TRF_TO_AGENT','تحويل من عميل إلى وكيل'),
 ('ADD_AGENT','إضافة وكيل'), ('ADD_SUBAGENT','إضافة وكيل فرعي'), ('ADD_POS','إضافة نقطة بيع'), ('SUSPEND_CHILD','إيقاف تابع وإعادة تفعيله'),
 ('CHILD_COMMISSION','تحديد عمولة تابع ضمن نصيبه'), ('CHILD_DAILY_LIMIT','تحديد الحد اليومي لتابع'), ('HIDE_ACCOUNTS','إخفاء الحسابات من قائمته'), ('INVITE','رمز دعوة لعميل'),
 ('SHARED_DEVICE','حساب عميل على جهاز بائع، بموافقة الدعم'), ('ALLOCATE_GUARANTEE','تخصيص ضمان لنقطة بيع') on conflict do nothing;
insert into core.kind_abilities(kind, ability, allowed)
select k, a, true from (values
 ('customer', array['BUY','RESERVE_SIM','TRF_CUSTOMER']),
 ('merchant', array['BUY','RESERVE_SIM','TRF_CUSTOMER']),
 ('distributor', array['BUY','SELL_CASH','SELL_SIM','CASH_TOPUP','TRF_CUSTOMER','TRF_AGENT','TRF_NETWORK','ADD_AGENT','SUSPEND_CHILD','CHILD_COMMISSION','CHILD_DAILY_LIMIT','HIDE_ACCOUNTS','INVITE','ALLOCATE_GUARANTEE']),
 ('agent', array['BUY','SELL_CASH','SELL_SIM','CASH_TOPUP','TRF_CUSTOMER','TRF_AGENT','TRF_NETWORK','ADD_SUBAGENT','ADD_POS','SUSPEND_CHILD','CHILD_COMMISSION','CHILD_DAILY_LIMIT','HIDE_ACCOUNTS','INVITE','ALLOCATE_GUARANTEE']),
 ('subagent', array['BUY','SELL_CASH','SELL_SIM','CASH_TOPUP','TRF_CUSTOMER','TRF_AGENT','TRF_NETWORK','HIDE_ACCOUNTS','INVITE']),
 ('pos', array['BUY','SELL_CASH','SELL_SIM','TRF_NETWORK'])) v(k, l) cross join unnest(v.l) a on conflict do nothing;

insert into core.limit_types(code, label, unit, missing_means, sort) values
 ('ORD_PER_OP','الشراء: للعملية','amount','deny',1), ('ORD_DAY','الشراء: لليوم','amount','deny',2), ('ORD_MONTH','الشراء: للشهر','amount','deny',3),
 ('TRF_PER_OP','التحويل: للعملية','amount','deny',4), ('TRF_DAY','التحويل: لليوم','amount','deny',5), ('TRF_MONTH','التحويل: للشهر','amount','deny',6),
 ('TOP_PER_OP','التغذية النقدية: للعملية','amount','deny',7), ('TOP_DAY','التغذية النقدية: لليوم','amount','deny',8), ('TOP_MONTH','التغذية النقدية: للشهر','amount','deny',9),
 ('NEW_DEVICE_DAY','الجهاز الجديد: لليوم','amount','deny',10), ('UNVERIFIED_DAY','رقم غير مؤكد: لليوم','amount','deny',11), ('MAX_BALANCE','الحد الأعلى للرصيد','amount','deny',12),
 ('REFUND_TOTAL','مجموع النقد الواجب الرد','amount','unlimited',13), ('GUARANTEE_MIN','الضمان: الحد الأدنى الباقي','amount','unlimited',14), ('GUARANTEE_CEILING','الضمان: سقف الالتزامات المفتوحة','amount','deny',15),
 ('CHILD_DAY','حد يومي وضعه من فوقه','amount','unlimited',16) on conflict do nothing;

------------------------------------------------------------------ أنواع حسابات الدفتر
insert into ledger.account_kinds(code, label, group_label, normal_side, non_negative, dimension) values
 ('customer_available','متاح','أموال أصحاب الحسابات','C',true,'account'), ('customer_reserved','محجوز','أموال أصحاب الحسابات','C',true,'account'), ('customer_commission','عمولات مستحقة','أموال أصحاب الحسابات','C',true,'account'),
 ('receivable','ذمم على الحسابات','أموال المنصة','D',true,'account'), ('bank','البنك','أموال المنصة','D',true,'money'), ('cash','الصندوق','أموال المنصة','D',true,'money'),
 ('provider_balance','رصيدنا لدى المزوّد','أموال المنصة','D',true,'provider'), ('provider_transit','تعبئات في الطريق','أموال المنصة','D',true,'provider'),
 ('stock_codes','مخزون الأكواد والكروت','أموال المنصة','D',true,'none'), ('stock_sims','مخزون الشرائح','أموال المنصة','D',true,'none'),
 ('supplier_payable','الموردون وأصحاب الشبكات','مستحقات للغير','C',true,'supplier'), ('unknown_deposits','إيداعات لم يُعرف صاحبها','مستحقات للغير','C',true,'none'),
 ('guarantee_misplaced','ضمانات لم تُنقل','مستحقات للغير','C',true,'none'), ('tax_payable','رسوم وضرائب مستحقة','مستحقات للغير','C',true,'none'),
 ('trust_money','حساب الضمانات والأمانات','الضمانات والأمانات','D',true,'money'), ('guarantee_available','ضمان البائع: المتاح','الضمانات والأمانات','C',true,'guarantee'),
 ('guarantee_reserved','ضمان البائع: المحجوز','الضمانات والأمانات','C',true,'guarantee'), ('customer_trust','أمانات الزبائن','الضمانات والأمانات','C',true,'none'),
 ('revenue_services','مبيعات الخدمات','الإيراد','C',false,'none'), ('revenue_transfer_fees','رسوم التحويل','الإيراد','C',false,'none'),
 ('cost_services','تكلفة الخدمات','التكاليف','D',false,'none'), ('commission_expense','مصروف العمولات','التكاليف','D',false,'none'), ('fx_difference','فروق الصرف','التكاليف','D',false,'none'),
 ('provider_difference','فروق تكلفة المزوّد','التكاليف','D',false,'none'), ('cancellation_loss','خسائر الإلغاء','التكاليف','D',false,'none'), ('stock_loss','خسائر المخزون','التكاليف','D',false,'none'),
 ('error_loss','خسائر أخطاء وتعويض','التكاليف','D',false,'none'), ('expense','بند مصروف','المصاريف','D',false,'expense'),
 ('fx_settlement','تسوية الصرف','التسوية','C',false,'none'), ('reconciliation','فروق قيد التحقيق','التسوية','D',false,'none'),
 ('capital','رأس المال','حقوق المالك','C',true,'none'), ('drawings','الأرباح المسحوبة','حقوق المالك','D',true,'none') on conflict do nothing;

-- قوالب القيود د1 إلى د53 كما في جدول الخطة، وما يجوز لكل منها أن يلمسه
with t(code, title, d, c) as (values
 (1,'حجز ثمن طلب','customer_available','customer_reserved'),
 (2,'نجاح طلب: البيع','customer_reserved','revenue_services'),
 (3,'نجاح طلب: التكلفة','cost_services','provider_balance,supplier_payable,stock_codes,stock_sims'),
 (4,'نجاح طلب: عمولة','commission_expense','customer_commission'),
 (5,'فشل طلب: إعادة المبلغ','customer_reserved','customer_available'),
 (6,'إلغاء بعد النجاح: البيع','revenue_services,customer_reserved','customer_reserved,customer_available'),
 (7,'إلغاء بعد النجاح: التكلفة','provider_balance,stock_codes,stock_sims,supplier_payable,cancellation_loss','cost_services'),
 (8,'إلغاء بعد النجاح: عمولة','customer_commission,customer_available,receivable','commission_expense'),
 (9,'نقل عمولة إلى المتاح','customer_commission','customer_available'),
 (10,'تغذية نقدية: حجز','customer_available','customer_reserved'),
 (11,'تغذية نقدية: اعتماد','customer_reserved','customer_available'),
 (12,'تغذية نقدية: رفض أو انتهاء مهلة','customer_reserved','customer_available'),
 (13,'تغذية نقدية: إلغاء من الإدارة','customer_available','customer_available'),
 (14,'تحويل داخلي','customer_available','customer_available,revenue_transfer_fees'),
 (15,'تحويل: إلغاء أو تخفيض من الإدارة','customer_available,revenue_transfer_fees','customer_available'),
 (16,'تغذية الشركة','bank,cash','customer_available'),
 (17,'إيداع لم يُعرف صاحبه','bank,cash','unknown_deposits'),
 (18,'تغذية الشركة من إيداع مجهول','unknown_deposits','customer_available'),
 (19,'رأس المال','bank,cash','capital'),
 (20,'سحب أرباح','drawings','bank,cash'),
 (21,'مصروف','expense','bank,cash'),
 (22,'تعبئة مزوّد: خروج المال','provider_transit','bank,cash'),
 (23,'تعبئة مزوّد: وصوله','provider_balance','provider_transit,provider_difference'),
 (24,'شراء مخزون','stock_codes,stock_sims','bank,cash,supplier_payable'),
 (25,'دفع مورّد','supplier_payable','bank,cash'),
 (26,'مخزون تالف أو مفقود','stock_loss,receivable','stock_codes,stock_sims'),
 (27,'فرق خصم المزوّد','provider_difference','provider_balance'),
 (28,'فرق في المطابقة','reconciliation','bank,cash'),
 (29,'أمانة زبون','trust_money','customer_trust'),
 (30,'نقل بين حسابين لنا','bank,cash','bank,cash'),
 (31,'تصحيح إضافة خاطئة','customer_available,receivable','bank,cash,unknown_deposits'),
 (32,'تحويل: زيادة من الإدارة','customer_available','customer_available,revenue_transfer_fees'),
 (33,'تحويل: حجز أثناء المراجعة','customer_available','customer_reserved'),
 (34,'إيداع ضمان','trust_money','guarantee_available'),
 (35,'تخصيص ضمان لنقطة بيع','guarantee_available','guarantee_available'),
 (36,'حجز ضمان','guarantee_available','guarantee_reserved'),
 (37,'تحرير ضمان','guarantee_reserved','guarantee_available'),
 (38,'دفع زبون من الضمان','guarantee_reserved,guarantee_available','trust_money'),
 (39,'حق زبون إلى الأمانات','guarantee_reserved','customer_trust'),
 (40,'إرجاع ضمان إلى صاحبه','guarantee_available','trust_money'),
 (41,'ضمان وصل إلى بنك الشركة','bank','guarantee_misplaced'),
 (42,'نقل ذلك الضمان','guarantee_misplaced','bank'),
 (43,'إلغاء متأخر دفعت الشركة نقصه','customer_reserved','bank,cash'),
 (44,'رسوم أو ضريبة صارت مستحقة','expense','tax_payable'),
 (45,'دفع رسوم أو ضريبة مستحقة','tax_payable','bank,cash'),
 (46,'حسم فرق تحقيق','expense,reconciliation','reconciliation,unknown_deposits'),
 (47,'أعاد المزوّد تكلفة سُجّلت خسارة','provider_balance','cancellation_loss'),
 (48,'استرداد رصيدنا من مزوّد','bank,cash','provider_balance'),
 (49,'إرجاع مخزون إلى المورّد','supplier_payable,bank,cash','stock_codes,stock_sims'),
 (50,'تعويض أو شطب ذمة','error_loss','customer_available,receivable'),
 (51,'سداد ذمة','customer_commission,customer_available','receivable'),
 (52,'بيع بين منطقتين: التكلفة','cost_services,fx_settlement','fx_settlement,provider_balance'),
 (53,'تسوية الصرف','fx_settlement,fx_difference,provider_balance,bank,cash','bank,cash,fx_difference,fx_settlement')),
 i as (insert into ledger.journal_templates(code, title, debit, credit) select code, title, d, c from t on conflict do nothing)
select 1;
insert into ledger.journal_rules(code, kind, side) select code, k, 'D' from ledger.journal_templates, unnest(string_to_array(debit, ',')) k on conflict do nothing;
insert into ledger.journal_rules(code, kind, side) select code, k, 'C' from ledger.journal_templates, unnest(string_to_array(credit, ',')) k on conflict do nothing;

------------------------------------------------------------------ الصلاحيات والأدوار الأولية
insert into auth.permissions(code, screen, label, owner_only, owner_first, sort) values
 ('home.view','ش1','الرئيسية',false,false,1), ('orders.view','ش2','عرض الطلبات',false,false,2), ('orders.cancel','ش2','إلغاء طلب',false,true,3),
 ('pending.view','ش3','عرض المعلقات',false,false,4), ('pending.resolve','ش3','حسم المعلقات',false,false,5), ('manual.execute','ش3','تنفيذ يدوي لما أُسند إليه',false,false,6), ('manual.review','ش3','مراجعة التنفيذ اليدوي',false,false,7), ('manual.approve','ش3','الموافقة على تنفيذ يدوي فوق الحد',false,false,8),
 ('disputes.view','ش4','عرض الاعتراضات',false,false,9), ('disputes.handle','ش4','الرد على الاعتراضات',false,false,10), ('refunds.resolve','ش4','النقد الواجب رده والاستثناءات',false,false,11), ('trust.manage','ش4','الأمانات',false,false,12),
 ('reports.finance','ش5','تقارير المال',false,false,13), ('reports.accounts','ش5','كشوف الحسابات',false,false,14), ('reports.operations','ش5','تقارير التشغيل',false,false,15), ('reports.inventory','ش5','تقارير المخزون',false,false,16), ('reports.owner','ش5','تقارير المالك',true,false,17), ('reports.export','ش5','التصدير إلى Excel',false,true,18),
 ('catalog.view','ش6','عرض الخدمات والمنتجات',false,false,19), ('catalog.edit','ش6','تعديل الخدمات والمنتجات',false,false,20), ('catalog.delete','ش6','حذف الخدمات وأرشفتها',false,true,21),
 ('inventory.view','ش9','عرض المخزون',false,false,22), ('inventory.edit','ش9','رفع الأكواد والشرائح',false,false,23), ('inventory.purchase','ش9','شراء المخزون وإرجاعه',false,false,24), ('inventory.writeoff','ش9','شطب المخزون',false,false,25),
 ('prices.view','ش12','عرض الأسعار',false,true,26), ('prices.edit','ش12','تعديل الأسعار',false,true,27), ('commissions.view','ش14','عرض العمولات',false,true,28), ('commissions.edit','ش14','تعديل العمولات',false,true,29),
 ('fees.edit','ش15','الرسوم والهوامش',false,true,30), ('fx.view','ش16','عرض أسعار الصرف',false,true,31), ('fx.edit','ش16','أسعار الصرف',false,true,32),
 ('providers.view','ش17','عرض المزوّدين',false,false,33), ('providers.edit','ش17','تعديل المزوّدين',false,true,34), ('providers.domain','ش17','نطاق مزوّد وحسابه البنكي وسقفه',true,false,35), ('providers.topup','ش17','تعبئة المزوّدين',false,false,36), ('routing.edit','ش18','الربط والأولوية',false,true,37),
 ('accounts.view','ش19','عرض العملاء',false,false,38), ('accounts.edit','ش19','بيانات العملاء وطلباتهم',false,false,39), ('accounts.status','ش19','حالة الحساب',false,false,40), ('accounts.limits','ش19','صلاحيات حساب وحدوده',false,true,41), ('accounts.identity','ش19','مراجعة الهويات',false,false,42), ('accounts.recover','ش19','استعادة الحسابات',false,false,43), ('accounts.reveal','ش19','كشف رقم جوال كامل',false,false,44),
 ('network.view','ش20','عرض الشبكة',false,false,45), ('network.edit','ش20','إضافة حسابات الشبكة واتفاقاتها',false,false,46), ('network.move','ش20','نقل حساب في الشبكة أو المنطقة',false,true,47), ('kinds.edit','ش21','أنواع الحسابات',true,false,48), ('staff.manage','ش22','الموظفون والأدوار',true,false,49),
 ('funding.view','ش23','عرض تغذية الشركة',false,false,50), ('funding.statement','ش23','رفع كشوف البنك',false,false,51), ('funding.approve','ش23','اعتماد الإيداعات',false,false,52), ('topups.view','ش24','عرض التغذية النقدية',false,false,53), ('topups.review','ش24','مراجعة التغذية النقدية',false,true,54),
 ('transfers.view','ش25','عرض التحويلات',false,false,55), ('transfers.adjust','ش25','تعديل التحويلات وإلغاؤها',false,true,56), ('guarantee.view','ش26','عرض الضمانات',false,false,57), ('guarantee.manage','ش26','إدارة الضمانات',false,false,58),
 ('ledger.view','ش27','عرض الدفتر',false,false,59), ('ledger.reverse','ش27','قيد عكسي',false,false,60), ('ledger.compensate','ش27','تعويض وشطب ذمة',true,false,61), ('settlement.view','ش28','عرض التسوية والمطابقة',false,false,62), ('settlement.manage','ش28','التسوية والمطابقة',false,false,63),
 ('capital.view','ش29','عرض رأس المال',false,false,64), ('capital.manage','ش29','تسجيل رأس المال',true,false,65), ('capital.match','ش29','مطابقة رأس المال مع البنك',false,false,66), ('drawings.view','ش30','عرض سحب الأرباح',false,true,67), ('drawings.approve','ش30','الموافقة الثانية على سحب الأرباح ورأس المال',false,true,68),
 ('expenses.view','ش31','عرض المصاريف',false,false,69), ('expenses.create','ش31','تسجيل مصروف',false,false,70), ('expenses.approve','ش31','اعتماد مصروف',false,false,71),
 ('regions.view','ش32','عرض المناطق',false,true,72), ('regions.edit','ش32','المناطق والعملات',false,true,73), ('availability.view','ش33','عرض التشغيل والإيقاف',false,false,74), ('availability.edit','ش33','التشغيل والإيقاف',false,false,75),
 ('locks.view','ش34','عرض الأقفال',false,false,76), ('locks.close','ش34','إغلاق قفل في الطوارئ',false,true,77), ('locks.open','ش34','فتح الأقفال',true,false,78), ('security.edit','ش35','حدود الأمان',true,false,79), ('security.second','ش35','الموافقة الثانية على رفع الحدود',false,true,80),
 ('notifications.view','ش36','عرض الإشعارات',false,false,81), ('notifications.edit','ش36','الأخبار والإعلانات',false,false,82), ('notifications.texts','ش36','نصوص الرسائل',false,true,83), ('settings.view','ش37','عرض الإعدادات العامة',true,false,84), ('settings.edit','ش37','الإعدادات العامة',true,false,85), ('audit.view','ش38','سجل التدقيق',true,false,86), ('me.view','ش39','حسابي',false,false,87) on conflict (code) do update set label = excluded.label, screen = excluded.screen, sort = excluded.sort;
insert into auth.roles(code, name, is_system) values ('operations','مدير تشغيل',true), ('accountant','محاسب',true), ('executor','موظف تنفيذ',true), ('support','دعم',true), ('stock','مسؤول مخزون',true) on conflict do nothing;
insert into auth.role_permissions(role_id, permission)
select r.id, p from auth.roles r join (values
 ('operations', array['home.view','orders.view','pending.view','pending.resolve','manual.execute','manual.review','manual.approve','disputes.view','disputes.handle','refunds.resolve','reports.operations','catalog.view','catalog.edit','inventory.view','providers.view','accounts.view','accounts.status','network.view','network.edit','availability.view','availability.edit','locks.view','notifications.view','notifications.edit','me.view']),
 ('accountant', array['home.view','orders.view','disputes.view','trust.manage','reports.finance','reports.accounts','reports.inventory','providers.view','providers.topup','inventory.view','inventory.purchase','inventory.writeoff','accounts.view','network.view','funding.view','funding.statement','funding.approve','topups.view','transfers.view','guarantee.view','guarantee.manage','ledger.view','ledger.reverse','settlement.view','settlement.manage','capital.view','capital.match','expenses.view','expenses.create','expenses.approve','locks.view','me.view']),
 ('executor', array['home.view','pending.view','manual.execute','me.view']),
 ('support', array['home.view','orders.view','disputes.view','disputes.handle','refunds.resolve','reports.accounts','accounts.view','accounts.edit','accounts.identity','accounts.recover','accounts.reveal','network.view','topups.view','transfers.view','guarantee.view','me.view']),
 ('stock', array['home.view','catalog.view','inventory.view','inventory.edit','reports.inventory','me.view'])) v(c, l) on v.c = r.code cross join unnest(v.l) p
 where not exists (select 1 from auth.role_permissions x where x.role_id = r.id) on conflict do nothing;

------------------------------------------------------------------ المدد والحدود الأولية، بحدودها الثابتة
insert into core.settings(key, label, group_code, kind, value, min_value, max_value, sensitive, owner_only, decision, help) values
 ('sim.reserve_for','حجز رقم الشريحة','durations','seconds','172800',3600,604800,false,true,null,'48 ساعة في البداية'),
 ('commission.release_after','انتظار العمولة قبل نقلها إلى المتاح','durations','seconds','86400',0,2592000,false,true,null,null),
 ('topup.confirm_within','تأكيد العميل للتغذية النقدية','durations','seconds','1800',300,86400,false,true,null,null),
 ('cash.freeze_after','رد النقد للزبون قبل تجميد البيع النقدي','durations','seconds','86400',3600,604800,true,true,null,null),
 ('cash.exception_for','سريان استثناء رفع التجميد','durations','seconds','604800',86400,1209600,true,true,null,null),
 ('guarantee.hold_for','الحجز المؤقت للضمان قبل قبض النقد','durations','seconds','300',60,600,true,true,null,null),
 ('guarantee.seller_answer','جواب البائع بعد فتح ملف الاسترداد','durations','seconds','86400',3600,604800,true,true,null,null),
 ('guarantee.pay_days','الدفع للزبون من الضمان بعد القرار، بأيام العمل','durations','integer','3',1,5,true,true,null,null),
 ('guarantee.seller_objection_days','اعتراض البائع على الخصم من ضمانه، بالأيام','durations','integer','7',1,30,true,true,null,null),
 ('guarantee.return_after_days','إرجاع الضمان بعد آخر بيع أو إغلاق، بالأيام','durations','integer','30',14,365,true,true,null,null),
 ('guarantee.statement_valid','صلاحية كشف حساب الضمانات','durations','seconds','259200',3600,604800,true,true,null,null),
 ('guarantee.bank_change_wait','أول دفع إلى حساب بنكي تغيّر','durations','seconds','259200',86400,2592000,true,true,null,null),
 ('cash.customer_objection_days','اعتراض زبون البيع النقدي بعد إغلاق مبلغه، بالأيام','durations','integer','30',14,365,true,true,null,null),
 ('cash.retry_without_code','إعادة المحاولة دون رمز من الزبون','durations','seconds','900',60,900,true,true,null,null),
 ('dispute.code_days','الاعتراض على كود لا يعمل، بالأيام','durations','integer','7',1,90,false,true,null,null),
 ('dispute.days','الاعتراض على بقية العمليات، بالأيام','durations','integer','30',1,365,false,true,null,null),
 ('dispute.first_reply_hours','أول رد على اعتراض، بساعات العمل','durations','integer','4',1,72,false,true,null,null),
 ('dispute.decision_days','القرار في اعتراض، بأيام العمل','durations','integer','3',1,30,false,true,null,null),
 ('manual.claim_hours','طلب يدوي لم يستلمه موظف، بساعات العمل','durations','integer','2',1,48,false,true,null,null),
 ('session.app_idle','جلسة التطبيق بلا استخدام','security','seconds','7776000',86400,15552000,true,true,null,null),
 ('session.panel_idle','إغلاق اللوحة عند الخمول','security','seconds','900',60,3600,true,true,null,null),
 ('app.lock_after','قفل التطبيق عند الخمول','security','seconds','300',30,3600,true,true,null,null),
 ('confirmation.valid_for','صلاحية تأكيد العملية الحساسة','security','seconds','120',30,300,true,true,null,null),
 ('operation.valid_for','انتظار الموافقة الثانية قبل أن تنتهي العملية','security','seconds','86400',3600,604800,true,true,null,'افتراض تقني: الخطة لا تحدد مدة انتظار الشخص الثاني'),
 ('recovery.owner_hold','توقف العمليات الحساسة بعد استعادة الحساب','security','seconds','86400',86400,2592000,true,true,null,null),
 ('recovery.customer_hold','توقف التحويل والتغذية بعد استعادة حساب عميل','security','seconds','86400',86400,2592000,true,true,null,null),
 ('device.low_limit_for','مدة الحد الأقل للجهاز الجديد','security','seconds','86400',3600,2592000,true,true,null,null),
 ('device.max_customer','عدد أجهزة العميل','security','integer','2',1,10,true,true,null,null),
 ('device.max_seller','عدد أجهزة البائع','security','integer','3',1,10,true,true,null,null),
 ('transfer.draft_valid','تأكيد تحويل مسجَّل قبل أن يُلغى','durations','seconds','600',60,3600,false,true,null,null),
 ('transfer.review_hold','حجز المبلغ لدى المستلم أثناء مراجعة تحويل','durations','seconds','259200',3600,259200,true,true,'Q66',null),
 ('transfer.adjust_max_days','أقدم تحويل يعدّله موظف، بالأيام','security','integer','90',1,365,true,true,null,null),
 ('account.inactive_after','وصف الحساب بأنه غير نشط','durations','seconds','7776000',86400,31536000,false,true,null,null),
 ('fx.rate_valid','صلاحية سعر الصرف','durations','seconds','86400',3600,604800,true,true,null,null),
 ('provider.wait_for','انتظار جواب المزوّد قبل المراجعة اليدوية','durations','seconds','1800',60,86400,false,true,null,null),
 ('provider.topup_alert','وصول تعبئة المزوّد قبل التنبيه','durations','seconds','86400',3600,604800,false,true,null,null),
 ('sync.keep_events','حفظ أحداث المزامنة','durations','seconds','2592000',604800,31536000,false,true,null,null),
 ('coverage.bank_valid','صلاحية كشف البنك وجرد الصندوق في التغطية','security','seconds','86400',3600,259200,true,true,null,null),
 ('coverage.provider_valid','صلاحية تأكيد رصيد المزوّد في التغطية','security','seconds','86400',3600,259200,true,true,null,null),
 ('coverage.reserve_bp','نسبة احتياطي النقد فوق الأرصدة الحرة','security','percent_bp','1000',500,10000,true,true,null,'10% في البداية، ولا تنزل عن 5%'),
 ('price.big_change_bp','تغيير سعر يلزمه تأكيد خاص','security','percent_bp','2000',100,2000,true,true,null,'20%'),
 ('fx.big_change_bp','تغيّر سعر صرف يلزمه شخص ثانٍ','security','percent_bp','null',0,10000,true,true,null,'فارغ: شخصان لكل تغيير'),
 ('cash.exception_per','استثناء التجميد: المبلغ الواحد','security','json','{}',null,null,true,true,null,'فارغ: الاستثناء مغلق'),
 ('cash.exception_total','استثناء التجميد: المجموع لكل بائع','security','json','{}',null,null,true,true,null,'فارغ: الاستثناء مغلق'),
 ('order.repeat_warning','تنبيه شراء مكرر','durations','seconds','600',60,86400,false,true,null,null),
 ('support.phones','أرقام الدعم','general','text','""',null,null,true,true,null,null),
 ('support.hours','أيام العمل وساعاته بتوقيت عدن','general','json','{"days":[6,0,1,2,3,4],"from":"08:00","to":"20:00"}',null,null,false,true,null,'0 الأحد ... 6 السبت'),
 ('app.update_url','رابط تحديث التطبيق','general','text','""',null,null,true,true,null,null),
 ('app.min_version','أقل نسخة مسموحة من التطبيق','general','integer','1',1,1000000,true,true,null,null),
 ('app.brand','الهوية والشعار','general','json','{"name":"أسس موبايل","logo_file_id":null}',null,null,false,true,null,null),
 ('sms.enabled','مزوّد الرسائل مفعّل','general','boolean','false',null,null,true,true,null,'يُفعَّل بعد إعداد المزوّد ونجاح اختباره'),
 ('sms.daily_budget','ميزانية رسائل الرمز في اليوم','security','integer','null',1,1000000,true,true,null,'فارغ: تنبيه فقط عند 500 رسالة'),
 ('module.self_registration','التسجيل الذاتي','modules','boolean','true',null,null,false,true,null,null),
 ('module.manual_execution','التنفيذ اليدوي','modules','boolean','true',null,null,false,true,null,null),
 ('module.transfers','التحويل الداخلي','modules','boolean','true',null,null,false,true,null,null),
 ('module.agent_topup','التغذية عبر الوكلاء','modules','boolean','true',null,null,false,true,null,null),
 ('module.cross_region','الشراء بين المنطقتين','modules','boolean','true',null,null,false,true,null,null) on conflict do nothing;

insert into core.reserved_names(pattern) values ('أسس موبايل'), ('اسس'), ('asas'), ('asus mobile'), ('الدعم'), ('دعم فني'), ('الإدارة'), ('خدمة العملاء'), ('support'), ('admin'), ('البنك'), ('بنك'), ('مصرف'), ('صرافة'), ('للصرافة'), ('الكريمي'), ('يمن موبايل'), ('سبأفون'), ('yemen mobile'), ('sabafon'), ('شركة واي'), ('الاتصالات') on conflict do nothing;

------------------------------------------------------------------ نصوص الإشعارات والرسائل
insert into core.message_templates(code, channel, title, body, variables) values
 ('sms.code','sms',null,'أسس موبايل: رمزك {code}. لا تعطه لأحد، ولو قال إنه من الدعم. صالح 10 دقائق.','{code}'),
 ('account.welcome','app','أهلاً بك في أسس موبايل','رقم حسابك {account_no}. احفظه، فهو لا يتغير أبداً.','{account_no}'),
 ('account.status','app','تغيّرت حالة حسابك','حالة حسابك الآن: {status}. السبب: {reason}','{status,reason}'),
 ('account.moved','app','تغيّر من يتبعه حسابك','حسابك يتبع الآن: {parent}. لا يتغير رصيدك ولا سجلك.','{parent}'),
 ('account.name_changed','app','تغيّر اسم حسابك','اسم حسابك الآن: {name}','{name}'),
 ('account.verified','app','وُثّق حسابك','راجعنا وثيقتك، وصار حسابك موثقاً.','{reason}'),
 ('account.verify_rejected','app','لم تُقبل وثيقتك','السبب: {reason}. تستطيع رفع وثيقة أخرى.','{reason}'),
 ('account.closure_rejected','app','طلب التوقف','لم يكتمل طلبك. السبب: {reason}','{reason}'),
 ('security.device_added','app','جهاز جديد على حسابك','أُضيف الجهاز «{device}». إن لم تكن أنت، أزله الآن من شاشة الأجهزة وغيّر رمزك.','{device}'),
 ('security.device_removed','app','أُزيل جهاز من حسابك','أُزيل الجهاز «{device}».','{device}'),
 ('security.pin_changed','app','تغيّر رمزك السري','تغيّر الرمز السري لحسابك، وانتهت جلسات أجهزتك الأخرى.','{}'),
 ('security.pin_locked','app','رمز سري خاطئ','خمس محاولات خاطئة. تتوقف العمليات المالية 15 دقيقة.','{}'),
 ('security.pin_hard_locked','app','حسابك مجمّد للحماية','عشر محاولات خاطئة للرمز السري. يلزم استعادة الحساب.','{}'),
 ('security.recovered','app','استُعيد حسابك','دخل الجهاز «{device}» إلى حسابك بالاستعادة. التحويل والتغذية متوقفان 24 ساعة على الأقل. إن لم تكن أنت، أوقفها من جهازك القديم.','{device}'),
 ('security.recovery_approved','app','طلب استعادة حسابك','اعتُمد طلب استعادة حسابك من جهاز آخر. إن لم تكن أنت، تواصل مع الدعم فوراً.','{}'),
 ('security.phone_changed','app','تغيّر رقم جوالك','من {old} إلى {new}. التحويل والتغذية متوقفان 24 ساعة.','{old,new}'),
 ('funding.posted','app','وصل رصيدك','أُضيف {amount} من إيداعك رقم {reference}.','{amount,reference}'),
 ('funding.rejected','app','طلب تغذية لم يُقبل','طلبك بمبلغ {amount} ومرجع {reference}. السبب: {reason}','{amount,reference,reason}'),
 ('funding.cancelled','app','أُلغيت تغذية','أُلغيت تغذية بمبلغ {amount}. عاد منها {back}، والباقي عليك {rest}. السبب: {reason}','{amount,back,rest,reason}') on conflict do nothing;
