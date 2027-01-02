-- صف المنصة ونوع بيئتها، ثم المنطقتان متوقفتين حتى تكتمل شروط كل منهما.
-- المحافظات أسماء إدارية فقط. والمديريات ومنطقة كل منها يحددها المالك من ش32، ولا تُفترض هنا.
insert into core.platform_state(id, environment) values (1, coalesce(nullif(current_setting('asas.seed_environment', true), ''), 'test')) on conflict do nothing;
insert into core.regions(code, name, currency, sort) values ('gov', 'مناطق الحكومة', 'YER-A', 1), ('sanaa', 'مناطق صنعاء', 'YER-S', 2) on conflict do nothing;
insert into core.governorates(name, sort)
select g, n from unnest(array['أمانة العاصمة','صنعاء','عدن','تعز','الحديدة','إب','ذمار','حجة','صعدة','عمران','المحويت','ريمة','البيضاء','مأرب','الجوف','شبوة','حضرموت','المهرة','أبين','لحج','الضالع','أرخبيل سقطرى']) with ordinality t(g, n)
on conflict do nothing;
